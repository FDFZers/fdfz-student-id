package user

import (
	"net/http"

	sq "github.com/Masterminds/squirrel"
	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/dto"
	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	permsvc "fdfz-student-id/internal/service/perm"
	presencesvc "fdfz-student-id/internal/service/presence"
	searchsvc "fdfz-student-id/internal/service/search"
	usersvc "fdfz-student-id/internal/service/user"
)

// searchCfg 用户搜索配置：可搜索字段、可排序字段、标签（用户类型/学校/在线状态）与返回列。
// 不提供数字用户 ID 的搜索字段，避免通过自增 ID 枚举用户；ID 仅用于结果与默认排序。
// 查询结果交给 usersJSON 过滤，因此 SQL 返回的完整用户记录不会被直接暴露给前端。
var searchCfg = searchsvc.SearchConfig{
	Table:          "users",
	Item:           "用户",
	Columns:        []string{"id", "username", "type", "student_num", "real_name", "school", "nickname", "signature", "bio", "visibilities", "password_reset_required", "created_at", "updated_at", "deleted_at"},
	Fields:         []searchsvc.Field{{ID: "username", Column: "username"}, {ID: "nickname", Column: "nickname"}, {ID: "student_num", Column: "student_num"}},
	MatchMethods:   searchsvc.MatchMethodValues(),
	SortableFields: []searchsvc.Field{{ID: "student_num", Column: "student_num"}, {ID: "created_at", Column: "created_at"}},
	Tags: []searchsvc.Tag{
		{ID: "type", Column: "type", ValueMap: searchsvc.ValueMapOf(model.UserTypeNames())},
		{ID: "school", Column: "school", ValueMap: searchsvc.ValueMapOf(model.SchoolNames())},
		{ID: "presence", ValueMap: searchsvc.ValueMapOf([]string{"online", "offline"})},
	},
	DefaultSortColumn: "id",
}

// removeSearchFields 返回过滤后的字段副本，不修改入参。
func removeSearchFields(fields []searchsvc.Field, ids ...string) []searchsvc.Field {
	removed := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		removed[id] = struct{}{}
	}
	result := make([]searchsvc.Field, 0, len(fields))
	for _, field := range fields {
		if _, ok := removed[field.ID]; ok {
			continue
		}
		result = append(result, field)
	}
	return result
}

// removeSearchTags 返回过滤后的标签副本，不修改入参。
func removeSearchTags(tags []searchsvc.Tag, ids ...string) []searchsvc.Tag {
	removed := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		removed[id] = struct{}{}
	}
	result := make([]searchsvc.Tag, 0, len(tags))
	for _, tag := range tags {
		if _, ok := removed[tag.ID]; ok {
			continue
		}
		result = append(result, tag)
	}
	return result
}

// searchConfigForClaims 按资料读权限返回裁剪后的搜索配置副本，防止用搜索计数探测不可读字段。
// 真实姓名属于敏感字段，只在拥有完整读取权限时才开放搜索。
func searchConfigForClaims(claims *model.RegisteredTokenClaims) *searchsvc.SearchConfig {
	cfg := searchCfg
	// 复制切片，避免向包级配置追加字段时修改共享数组。
	cfg.Fields = append([]searchsvc.Field(nil), cfg.Fields...)
	cfg.SortableFields = append([]searchsvc.Field(nil), cfg.SortableFields...)
	cfg.Tags = append([]searchsvc.Tag(nil), cfg.Tags...)

	if !permsvc.HasPermission(claims, permsvc.PermUsersProfileReadBasic) {
		cfg.Fields = removeSearchFields(cfg.Fields, "username", "nickname")
	}
	if !permsvc.HasPermission(claims, permsvc.PermUsersProfileReadIdentity) {
		cfg.Fields = removeSearchFields(cfg.Fields, "student_num")
		cfg.SortableFields = removeSearchFields(cfg.SortableFields, "student_num")
	}
	if permsvc.HasPermission(claims, permsvc.PermUsersProfileReadRealName) {
		cfg.Fields = append(cfg.Fields, searchsvc.Field{ID: "real_name", Column: "real_name"})
	}

	// 标签同样按权限提供：类型/学校属于他人身份资料；在线状态需无视可见性的读取权限，
	// 否则筛选结果会泄露未公开在线状态用户的在线情况。
	if !permsvc.HasPermission(claims, permsvc.PermUsersProfileReadIdentity) {
		cfg.Tags = removeSearchTags(cfg.Tags, "type", "school")
	}
	if !permsvc.HasPermission(claims, permsvc.PermUsersPresenceRead) {
		cfg.Tags = removeSearchTags(cfg.Tags, "presence")
	}
	return &cfg
}

// searchInfoHandler 返回用户搜索的字段、匹配方法、可排序字段与标签取值。
func searchInfoHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)
	c.JSON(http.StatusOK, searchsvc.GetInfo(searchConfigForClaims(claims)))
	return nil
}

// searchQueryHandler 执行用户搜索并返回总数与过滤后的用户资料；需要 users.list 权限。
// 搜索会返回已软删除用户（deleted_at 非空），由 usersJSON 输出 deleted 标记。
func searchQueryHandler(c *gin.Context) *errs.Error {
	var req searchsvc.SearchRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		return err
	}

	claims := httpx.MustGetClaims(c)
	c.Request = c.Request.WithContext(usersvc.WithFollowRelationshipCache(c.Request.Context()))
	cfg := searchConfigForClaims(claims)

	// 在线状态来自 Redis 实时集合，无法用普通列标签表达，这里单独转换为 SQL 条件。
	// 只有拥有无视可见性读取权限的调用方才能使用该标签，避免筛选结果泄露他人未公开的在线状态。
	if selection, ok := req.Tags["presence"]; ok && permsvc.HasPermission(claims, permsvc.PermUsersPresenceRead) {
		onlineIDs, presenceErr := presencesvc.OnlineIDs(c.Request.Context())
		if presenceErr != nil {
			return presenceErr
		}
		condition, conditionErr := presenceSearchCondition(selection, onlineIDs)
		if conditionErr != nil {
			return conditionErr
		}
		delete(req.Tags, "presence")
		if condition != nil {
			cfg.AdditionalWhere = append(append([]sq.Sqlizer(nil), cfg.AdditionalWhere...), condition)
		}
	}

	users, err := searchsvc.ExecSearch[model.User](c.Request.Context(), cfg, &req)
	if err != nil {
		return err
	}

	filtered, err := dto.UsersJSON(c.Request.Context(), claims, users.Data...)
	if err != nil {
		return err
	}
	attachPresence(c, claims, filtered, users.Data)

	httpx.RespondList(c, users.Count, filtered)
	return nil
}

// presenceSearchCondition 把在线状态标签转换为基于在线用户 ID 集合的 SQL 条件。
// include 内多个值之间为 OR，exclude 的每个值之间为 AND，与搜索服务的标签语义一致。
func presenceSearchCondition(
	selection searchsvc.TagSelection,
	onlineIDs []int64,
) (sq.Sqlizer, *errs.Error) {
	var conditions []sq.Sqlizer

	var included []sq.Sqlizer
	for _, value := range selection.Include {
		switch value {
		case "online":
			included = append(included, sq.Expr("users.id = ANY(?)", onlineIDs))
		case "offline":
			included = append(included, sq.Expr("NOT (users.id = ANY(?))", onlineIDs))
		default:
			return nil, errs.BadRequestError().AppendDetails("标签不存在：presence." + value)
		}
	}
	if len(included) > 0 {
		conditions = append(conditions, sq.Or(included))
	}

	for _, value := range selection.Exclude {
		switch value {
		case "online":
			conditions = append(conditions, sq.Expr("NOT (users.id = ANY(?))", onlineIDs))
		case "offline":
			conditions = append(conditions, sq.Expr("users.id = ANY(?)", onlineIDs))
		default:
			return nil, errs.BadRequestError().AppendDetails("标签不存在：presence." + value)
		}
	}

	if len(conditions) == 0 {
		return nil, nil
	}
	return sq.And(conditions), nil
}
