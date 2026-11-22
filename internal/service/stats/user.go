package stats

import (
	"context"
	"errors"
	"fmt"

	"fdfz-student-id/internal/db"
	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	permsvc "fdfz-student-id/internal/service/perm"
	usersvc "fdfz-student-id/internal/service/user"

	"github.com/guregu/null/v6"
	"github.com/jackc/pgx/v5"
)

const userStatSelect = `
SELECT d.id, d.key, d.name, d.description, d.icon, d.unit, d.value_type, d.decimals,
       d.user_configurable, d.allow_pin,
       v.value::float8, v.updated_at,
       COALESCE(s.visibility, d.default_visibility) AS effective_visibility,
       (s.visibility IS NOT NULL) AS overridden,
       COALESCE(s.pinned, FALSE) AS pinned,
       s.pin_position,
       a.id, a.namespace, a.name, a.owner_user_id
FROM stat_values v
JOIN stat_definitions d
    ON d.id = v.definition_id AND d.deleted_at IS NULL AND d.status = 'active'
JOIN apps a
    ON a.id = d.app_id AND a.deleted_at IS NULL AND a.status = 'active'
LEFT JOIN user_stat_settings s
    ON s.user_id = v.user_id AND s.definition_id = d.id
`

type scannedUserStat struct {
	stat        UserStat
	appOwnerID  int64
	pinned      bool
	pinPosition null.Int
}

func scanUserStat(rows pgx.Rows) (*scannedUserStat, *errs.Error) {
	var (
		row          scannedUserStat
		visibility   model.Visibility
		overridden   bool
		appID        int64
		appNamespace string
		appName      string
	)
	if err := rows.Scan(
		&row.stat.DefinitionID, &row.stat.Key, &row.stat.Name, &row.stat.Description,
		&row.stat.Icon, &row.stat.Unit, &row.stat.ValueType, &row.stat.Decimals,
		&row.stat.UserConfigurable, &row.stat.AllowPin,
		&row.stat.Value, &row.stat.UpdatedAt,
		&visibility, &overridden,
		&row.pinned, &row.pinPosition,
		&appID, &appNamespace, &appName, &row.appOwnerID,
	); err != nil {
		return nil, errs.CreatePGError(err, "统计数据", "Failed to scan user stat")
	}
	row.stat.Visibility = visibility
	if overridden {
		row.stat.VisibilitySource = "user"
	} else {
		row.stat.VisibilitySource = "definition"
	}
	row.stat.App = StatApp{
		ID:        appID,
		Namespace: appNamespace,
		Name:      appName,
		IconURL:   appIconURL(appID),
	}
	return &row, nil
}

// ListUserStats 返回某用户主页统计页的数据。
// 他人视图按可见性/app 拥有者过滤，且不返回置顶设置；本人视图返回全部并带置顶信息。
func ListUserStats(
	ctx context.Context,
	claims *model.RegisteredTokenClaims,
	targetUserID int64,
) ([]*UserStat, *errs.Error) {
	isSelf := claims.UserID == targetUserID
	isAdmin := permsvc.HasPermission(claims, permsvc.PermUsersStatsRead)

	var allowed bool
	if isSelf {
		allowed = permsvc.HasPermission(claims, permsvc.PermUserStatsRead)
	} else {
		allowed = permsvc.HasPermission(claims, permsvc.PermUsersStatsReadAllowed)
	}
	if !allowed {
		return nil, errs.PermissionDeniedError().AppendDetails("权限不足", "鉴权失败").Seal()
	}

	relationship := model.RelationshipNone
	if !isSelf && !isAdmin {
		rel, err := usersvc.GetFollowRelationship(ctx, claims.UserID, targetUserID)
		if err != nil {
			return nil, err
		}
		relationship = rel
	}

	rows, err := db.R.Query(ctx, userStatSelect+` WHERE v.user_id = $1 ORDER BY a.id, d.sort_order, d.id`, targetUserID)
	if err != nil {
		return nil, errs.CreatePGError(err, "统计数据", "Failed to query user stats")
	}
	defer rows.Close()

	result := make([]*UserStat, 0)
	for rows.Next() {
		row, e := scanUserStat(rows)
		if e != nil {
			return nil, e
		}
		if !isSelf && !isAdmin {
			// 普通用户需按可见性或 app 拥有者身份放行。
			if row.appOwnerID != claims.UserID {
				switch row.stat.Visibility {
				case model.VisibilityPublic:
				case model.VisibilityFriends:
					if relationship != model.RelationshipFriends {
						continue
					}
				default:
					continue
				}
			}
		}
		if isSelf {
			pinned := row.pinned
			row.stat.Pinned = &pinned
			if row.pinPosition.Valid {
				position := int16(row.pinPosition.Int64)
				row.stat.PinPosition = &position
			}
		}
		result = append(result, &row.stat)
	}
	if err := rows.Err(); err != nil {
		return nil, errs.CreatePGError(err, "统计数据", "Failed to iterate user stats")
	}
	return result, nil
}

const pinnedStatsSelect = `
SELECT d.id, d.key, d.name, d.description, d.icon, d.unit, d.value_type, d.decimals,
       d.user_configurable, d.allow_pin,
       v.value::float8, v.updated_at,
       COALESCE(s.visibility, d.default_visibility) AS effective_visibility,
       (s.visibility IS NOT NULL) AS overridden,
       s.pin_position,
       a.id, a.namespace, a.name
FROM user_stat_settings s
JOIN stat_values v
    ON v.user_id = s.user_id AND v.definition_id = s.definition_id
JOIN stat_definitions d
    ON d.id = s.definition_id AND d.deleted_at IS NULL AND d.status = 'active'
JOIN apps a
    ON a.id = d.app_id AND a.deleted_at IS NULL AND a.status = 'active'
WHERE s.user_id = $1 AND s.pinned
ORDER BY s.pin_position
`

// ListPinnedStats 返回某用户置顶的统计项；仅供本人或管理员查看。
func ListPinnedStats(ctx context.Context, userID int64) ([]*UserStat, *errs.Error) {
	rows, err := db.R.Query(ctx, pinnedStatsSelect, userID)
	if err != nil {
		return nil, errs.CreatePGError(err, "统计数据", "Failed to query pinned stats")
	}
	defer rows.Close()

	result := make([]*UserStat, 0, PinLimit)
	for rows.Next() {
		var (
			stat         UserStat
			visibility   model.Visibility
			overridden   bool
			position     null.Int
			appID        int64
			appNamespace string
			appName      string
		)
		if err := rows.Scan(
			&stat.DefinitionID, &stat.Key, &stat.Name, &stat.Description,
			&stat.Icon, &stat.Unit, &stat.ValueType, &stat.Decimals,
			&stat.UserConfigurable, &stat.AllowPin,
			&stat.Value, &stat.UpdatedAt,
			&visibility, &overridden,
			&position,
			&appID, &appNamespace, &appName,
		); err != nil {
			return nil, errs.CreatePGError(err, "统计数据", "Failed to scan pinned stat")
		}
		stat.Visibility = visibility
		if overridden {
			stat.VisibilitySource = "user"
		} else {
			stat.VisibilitySource = "definition"
		}
		stat.App = StatApp{
			ID:        appID,
			Namespace: appNamespace,
			Name:      appName,
			IconURL:   appIconURL(appID),
		}
		pinned := true
		stat.Pinned = &pinned
		if position.Valid {
			pos := int16(position.Int64)
			stat.PinPosition = &pos
		}
		result = append(result, &stat)
	}
	if err := rows.Err(); err != nil {
		return nil, errs.CreatePGError(err, "统计数据", "Failed to iterate pinned stats")
	}
	return result, nil
}

// ListPinnedProfileStats 返回用户资料中应展示的置顶统计项。
// 与 ListPinnedStats 不同，它会按调用者权限和统计可见性过滤，供个人资料接口使用。
func ListPinnedProfileStats(
	ctx context.Context,
	claims *model.RegisteredTokenClaims,
	targetUserID int64,
) ([]*UserStat, *errs.Error) {
	isSelf := claims.UserID == targetUserID
	isAdmin := permsvc.HasPermission(claims, permsvc.PermUsersStatsRead)

	var allowed bool
	if isSelf {
		allowed = permsvc.HasPermission(claims, permsvc.PermUserStatsRead)
	} else {
		allowed = permsvc.HasPermission(claims, permsvc.PermUsersStatsReadAllowed)
	}
	if !allowed {
		return nil, errs.PermissionDeniedError().AppendDetails("权限不足", "鉴权失败").Seal()
	}

	relationship := model.RelationshipNone
	if !isSelf && !isAdmin {
		rel, err := usersvc.GetFollowRelationship(ctx, claims.UserID, targetUserID)
		if err != nil {
			return nil, err
		}
		relationship = rel
	}

	rows, err := db.R.Query(ctx, userStatSelect+`
WHERE v.user_id = $1 AND COALESCE(s.pinned, FALSE)
ORDER BY s.pin_position, d.sort_order, d.id`, targetUserID)
	if err != nil {
		return nil, errs.CreatePGError(err, "统计数据", "Failed to query profile pinned stats")
	}
	defer rows.Close()

	result := make([]*UserStat, 0, PinLimit)
	for rows.Next() {
		row, e := scanUserStat(rows)
		if e != nil {
			return nil, e
		}
		if !isSelf && !isAdmin {
			if row.appOwnerID != claims.UserID {
				switch row.stat.Visibility {
				case model.VisibilityPublic:
				case model.VisibilityFriends:
					if relationship != model.RelationshipFriends {
						continue
					}
				default:
					continue
				}
			}
		}
		pinned := true
		row.stat.Pinned = &pinned
		if row.pinPosition.Valid {
			position := int16(row.pinPosition.Int64)
			row.stat.PinPosition = &position
		}
		result = append(result, &row.stat)
	}
	if err := rows.Err(); err != nil {
		return nil, errs.CreatePGError(err, "统计数据", "Failed to iterate profile pinned stats")
	}
	return result, nil
}

const pinnedDefinitionIDsSQL = `
SELECT s.definition_id
FROM user_stat_settings s
JOIN stat_values v
    ON v.user_id = s.user_id AND v.definition_id = s.definition_id
JOIN stat_definitions d
    ON d.id = s.definition_id AND d.deleted_at IS NULL AND d.status = 'active'
JOIN apps a
    ON a.id = d.app_id AND a.deleted_at IS NULL AND a.status = 'active'
WHERE s.user_id = $1 AND s.pinned
ORDER BY s.pin_position
`

func listPinnedDefinitionIDs(ctx context.Context, tx pgx.Tx, userID int64) ([]int64, *errs.Error) {
	rows, err := tx.Query(ctx, pinnedDefinitionIDsSQL, userID)
	if err != nil {
		return nil, errs.CreatePGError(err, "统计数据", "Failed to query pinned definition ids")
	}
	defer rows.Close()

	ids := make([]int64, 0, PinLimit)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, errs.CreatePGError(err, "统计数据", "Failed to scan pinned definition id")
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, errs.CreatePGError(err, "统计数据", "Failed to iterate pinned definition ids")
	}
	return ids, nil
}

const clearPinsSQL = `
UPDATE user_stat_settings
SET pinned = FALSE, pin_position = NULL
WHERE user_id = $1 AND pinned
`

const upsertPinsSQL = `
INSERT INTO user_stat_settings (user_id, definition_id, pinned, pin_position)
SELECT $1, u.definition_id, TRUE, u.position
FROM unnest($2::bigint[], $3::smallint[]) AS u(definition_id, position)
ON CONFLICT (user_id, definition_id) DO UPDATE
SET pinned = TRUE,
    pin_position = EXCLUDED.pin_position
`

func rewritePins(ctx context.Context, tx pgx.Tx, userID int64, definitionIDs []int64) *errs.Error {
	if _, err := tx.Exec(ctx, clearPinsSQL, userID); err != nil {
		return errs.CreatePGError(err, "统计数据", "Failed to clear stat pins")
	}
	if len(definitionIDs) == 0 {
		return nil
	}

	positions := make([]int16, 0, len(definitionIDs))
	for index := range definitionIDs {
		positions = append(positions, int16(index))
	}
	if _, err := tx.Exec(ctx, upsertPinsSQL, userID, definitionIDs, positions); err != nil {
		return errs.CreatePGError(err, "统计数据", "Failed to write stat pins")
	}
	return nil
}

const pinnableDefinitionsSQL = `
SELECT d.id, d.allow_pin, d.status, d.deleted_at, a.status, a.deleted_at
FROM stat_definitions d
JOIN apps a ON a.id = d.app_id
WHERE d.id = ANY($1)
FOR SHARE OF d, a
`

const userHasDefinitionValuesSQL = `
SELECT definition_id
FROM stat_values
WHERE user_id = $1 AND definition_id = ANY($2)
`

// validatePinnable 校验一组定义是否存在、可置顶且用户有值。
func validatePinnable(ctx context.Context, tx pgx.Tx, userID int64, definitionIDs []int64) *errs.Error {
	if len(definitionIDs) == 0 {
		return nil
	}

	type definitionState struct {
		allowPin     bool
		status       model.StatStatus
		deletedAt    null.Time
		appStatus    model.AppStatus
		appDeletedAt null.Time
	}
	states := make(map[int64]definitionState, len(definitionIDs))
	rows, err := tx.Query(ctx, pinnableDefinitionsSQL, definitionIDs)
	if err != nil {
		return errs.CreatePGError(err, "统计数据", "Failed to query pinnable definitions")
	}
	for rows.Next() {
		var (
			id    int64
			state definitionState
		)
		if err := rows.Scan(&id, &state.allowPin, &state.status, &state.deletedAt, &state.appStatus, &state.appDeletedAt); err != nil {
			rows.Close()
			return errs.CreatePGError(err, "统计数据", "Failed to scan pinnable definition")
		}
		states[id] = state
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return errs.CreatePGError(err, "统计数据", "Failed to iterate pinnable definitions")
	}
	rows.Close()

	for _, definitionID := range definitionIDs {
		state, ok := states[definitionID]
		if !ok || state.deletedAt.Valid || state.status != model.StatStatusActive ||
			state.appDeletedAt.Valid || state.appStatus != model.AppStatusActive {
			return errs.BadRequestError().AppendDetails("统计项不存在或已下线")
		}
		if !state.allowPin {
			return errs.BadRequestError().AppendDetails("该统计项不允许置顶")
		}
	}

	withValues := make(map[int64]struct{}, len(definitionIDs))
	rows, err = tx.Query(ctx, userHasDefinitionValuesSQL, userID, definitionIDs)
	if err != nil {
		return errs.CreatePGError(err, "统计数据", "Failed to query stat values for pin")
	}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return errs.CreatePGError(err, "统计数据", "Failed to scan stat value for pin")
		}
		withValues[id] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return errs.CreatePGError(err, "统计数据", "Failed to iterate stat values for pin")
	}
	rows.Close()

	for _, definitionID := range definitionIDs {
		if _, ok := withValues[definitionID]; !ok {
			return errs.BadRequestError().AppendDetails("该统计项暂无数据，不能置顶")
		}
	}
	return nil
}

// SetPins 全量替换用户置顶列表；数组顺序即侧边栏顺序。
func SetPins(ctx context.Context, userID int64, definitionIDs []int64) ([]*UserStat, *errs.Error) {
	if len(definitionIDs) > PinLimit {
		return nil, errs.BadRequestError().AppendDetails("最多置顶 6 个统计项")
	}
	seen := make(map[int64]struct{}, len(definitionIDs))
	for _, definitionID := range definitionIDs {
		if _, duplicate := seen[definitionID]; duplicate {
			return nil, errs.BadRequestError().AppendDetails("置顶列表包含重复项")
		}
		seen[definitionID] = struct{}{}
	}

	tx, e := db.R.Begin(ctx)
	if e != nil {
		return nil, errs.CreatePGError(e, "统计数据", "Failed to begin transaction")
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	if err := lockUserForStats(ctx, tx, userID); err != nil {
		return nil, err
	}
	if err := validatePinnable(ctx, tx, userID, definitionIDs); err != nil {
		return nil, err
	}
	if err := rewritePins(ctx, tx, userID, definitionIDs); err != nil {
		return nil, err
	}
	if e := tx.Commit(ctx); e != nil {
		return nil, errs.CreatePGError(e, "统计数据", "Failed to commit transaction")
	}
	return ListPinnedStats(ctx, userID)
}

// SetPin 置顶或取消置顶单个统计项；position 为空时追加到末尾，越界时收敛到有效范围。
func SetPin(
	ctx context.Context,
	userID, definitionID int64,
	pinned bool,
	position *int16,
) ([]*UserStat, *errs.Error) {
	tx, e := db.R.Begin(ctx)
	if e != nil {
		return nil, errs.CreatePGError(e, "统计数据", "Failed to begin transaction")
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	if err := lockUserForStats(ctx, tx, userID); err != nil {
		return nil, err
	}

	current, err := listPinnedDefinitionIDs(ctx, tx, userID)
	if err != nil {
		return nil, err
	}

	wasPinned := false
	filtered := make([]int64, 0, len(current))
	for _, id := range current {
		if id == definitionID {
			wasPinned = true
			continue
		}
		filtered = append(filtered, id)
	}

	// 已置顶且未指定新位置：保持原顺序，幂等返回。
	if pinned && wasPinned && position == nil {
		_ = tx.Rollback(ctx)
		return ListPinnedStats(ctx, userID)
	}

	if pinned {
		if err := validatePinnable(ctx, tx, userID, []int64{definitionID}); err != nil {
			return nil, err
		}
		if len(filtered) >= PinLimit {
			return nil, errs.BadRequestError().AppendDetails("最多置顶 6 个统计项")
		}
		insertAt := len(filtered)
		if position != nil {
			insertAt = int(*position)
			if insertAt < 0 {
				insertAt = 0
			}
			if insertAt > len(filtered) {
				insertAt = len(filtered)
			}
		}
		filtered = append(filtered, 0)
		copy(filtered[insertAt+1:], filtered[insertAt:])
		filtered[insertAt] = definitionID
	}

	if err := rewritePins(ctx, tx, userID, filtered); err != nil {
		return nil, err
	}
	if e := tx.Commit(ctx); e != nil {
		return nil, errs.CreatePGError(e, "统计数据", "Failed to commit transaction")
	}
	return ListPinnedStats(ctx, userID)
}

const visibilityDefinitionSQL = `
SELECT d.app_id, d.default_visibility, d.user_configurable, d.status, d.deleted_at,
       a.status, a.deleted_at, a.owner_user_id,
       s.visibility
FROM stat_definitions d
JOIN apps a ON a.id = d.app_id
LEFT JOIN user_stat_settings s
    ON s.user_id = $2 AND s.definition_id = d.id
WHERE d.id = $1 AND d.deleted_at IS NULL
`

// GetVisibility 返回某用户某统计项的最终可见性与来源；管理员/app 拥有者/本人可查看。
func GetVisibility(
	ctx context.Context,
	claims *model.RegisteredTokenClaims,
	targetUserID, definitionID int64,
) (*VisibilityInfo, *errs.Error) {
	var (
		info              VisibilityInfo
		defaultVisibility model.Visibility
		status            model.StatStatus
		deletedAt         null.Time
		appStatus         model.AppStatus
		appDeletedAt      null.Time
		appOwnerUserID    int64
		override          null.String
	)
	err := db.R.QueryRow(ctx, visibilityDefinitionSQL, definitionID, targetUserID).Scan(
		&info.AppID, &defaultVisibility, &info.UserConfigurable, &status, &deletedAt,
		&appStatus, &appDeletedAt, &appOwnerUserID,
		&override,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errs.NotFoundError().AppendDetails("统计项不存在")
		}
		return nil, errs.CreatePGError(err, "统计数据", "Failed to query stat visibility")
	}
	if deletedAt.Valid || status != model.StatStatusActive || appDeletedAt.Valid || appStatus != model.AppStatusActive {
		return nil, errs.NotFoundError().AppendDetails("统计项不存在或已下线")
	}
	var allowed bool
	if claims.UserID == targetUserID {
		allowed = permsvc.HasPermission(claims, permsvc.PermUserStatsRead)
	} else if permsvc.HasPermission(claims, permsvc.PermUsersStatsRead) {
		allowed = true
	} else {
		allowed = permsvc.HasPermission(claims, permsvc.PermUsersStatsReadAllowed) &&
			appOwnerUserID == claims.UserID
	}
	if !allowed {
		return nil, errs.PermissionDeniedError().AppendDetails("权限不足", "鉴权失败").Seal()
	}

	info.UserID = targetUserID
	info.DefinitionID = definitionID
	info.DefinitionDefault = defaultVisibility
	info.Visibility = defaultVisibility
	info.Source = "definition"
	if override.Valid {
		overrideVisibility := model.Visibility(override.String)
		if overrideVisibility.IsValid() {
			info.Visibility = overrideVisibility
			info.Source = "user"
		}
	}
	return &info, nil
}

const setVisibilitySQL = `
INSERT INTO user_stat_settings (user_id, definition_id, visibility)
VALUES ($1, $2, $3)
ON CONFLICT (user_id, definition_id) DO UPDATE
SET visibility = EXCLUDED.visibility
`

const resetVisibilitySQL = `
UPDATE user_stat_settings
SET visibility = NULL
WHERE user_id = $1 AND definition_id = $2
`

const visibilityWritableDefinitionSQL = `
SELECT d.user_configurable, d.status, d.deleted_at, a.status, a.deleted_at
FROM stat_definitions d
JOIN apps a ON a.id = d.app_id
WHERE d.id = $1 AND d.deleted_at IS NULL
FOR SHARE OF d, a
`

const userHasDefinitionValueSQL = `
SELECT EXISTS (
    SELECT 1 FROM stat_values WHERE user_id = $1 AND definition_id = $2
)
`

// SetVisibility 设置或重置用户自己对某统计项的可见性；visibility 为 nil 表示恢复默认。
func SetVisibility(
	ctx context.Context,
	claims *model.RegisteredTokenClaims,
	userID, definitionID int64,
	visibility *model.Visibility,
) (*VisibilityInfo, *errs.Error) {
	tx, e := db.R.Begin(ctx)
	if e != nil {
		return nil, errs.CreatePGError(e, "统计数据", "Failed to begin transaction")
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	var (
		userConfigurable bool
		status           model.StatStatus
		deletedAt        null.Time
		appStatus        model.AppStatus
		appDeletedAt     null.Time
	)
	err := tx.QueryRow(ctx, visibilityWritableDefinitionSQL, definitionID).Scan(
		&userConfigurable, &status, &deletedAt, &appStatus, &appDeletedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errs.NotFoundError().AppendDetails("统计项不存在")
		}
		return nil, errs.CreatePGError(err, "统计数据", "Failed to query stat definition")
	}
	if deletedAt.Valid || status != model.StatStatusActive || appDeletedAt.Valid || appStatus != model.AppStatusActive {
		return nil, errs.NotFoundError().AppendDetails("统计项不存在或已下线")
	}
	if !userConfigurable {
		return nil, errs.IllegalStateError().AppendDetails("该统计项的可见性由应用固定").Seal()
	}

	var hasValue bool
	if err := tx.QueryRow(ctx, userHasDefinitionValueSQL, userID, definitionID).Scan(&hasValue); err != nil {
		return nil, errs.CreatePGError(err, "统计数据", "Failed to check stat value")
	}
	if !hasValue {
		return nil, errs.NotFoundError().AppendDetails("该统计项暂无数据")
	}

	if visibility == nil {
		if _, e := tx.Exec(ctx, resetVisibilitySQL, userID, definitionID); e != nil {
			return nil, errs.CreatePGError(e, "统计数据", "Failed to reset stat visibility")
		}
	} else {
		if _, e := tx.Exec(ctx, setVisibilitySQL, userID, definitionID, *visibility); e != nil {
			return nil, errs.CreatePGError(e, "统计数据", "Failed to set stat visibility")
		}
	}

	if e := tx.Commit(ctx); e != nil {
		return nil, errs.CreatePGError(e, "统计数据", "Failed to commit transaction")
	}

	return GetVisibility(ctx, claims, userID, definitionID)
}

func appIconURL(appID int64) string {
	return fmt.Sprintf("/api/v1/app/%d/icon", appID)
}
