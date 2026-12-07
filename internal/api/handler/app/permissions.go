package app

import (
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/dto"
	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	appsvc "fdfz-student-id/internal/service/app"
	oauthsvc "fdfz-student-id/internal/service/oauth"
	userpermsvc "fdfz-student-id/internal/service/userperm"
	"fdfz-student-id/internal/validation"
)

// appPermissionDefItem 是应用全量同步中的一条权限定义。
type appPermissionDefItem struct {
	Permission  string `json:"permission"`  // 完整权限串，命名空间必须是当前应用
	Description string `json:"description"` // 权限描述，最长 256 个字符
	Requestable bool   `json:"requestable"` // 是否允许用户授权给应用
}

// syncAppPermissionsRequest 是应用启动时全量同步权限定义的请求体。
// permissions 必须是完整快照：未出现的旧权限会被删除。
type syncAppPermissionsRequest struct {
	Permissions *[]appPermissionDefItem `json:"permissions"`
}

// syncAppPermissionsHandler 用客户端密钥认证应用，并用一次请求全量同步该应用的权限定义。
// 请求中的权限列表是完整快照：缺失的旧权限会被删除，并清理对应的用户授权与授权记录。
// 核心应用的权限由迁移维护，不允许通过本接口同步。
func syncAppPermissionsHandler(c *gin.Context) *errs.Error {
	appNamespace, clientSecret, err := httpx.AppBasicAuth(c)
	if err != nil {
		return err
	}
	app, err := oauthsvc.AuthenticateClientWithSecret(c.Request.Context(), appNamespace, clientSecret)
	if err != nil {
		return err
	}
	if app.Namespace == appsvc.CoreNamespace {
		return errs.ForbiddenError().AppendDetails("核心应用的权限定义由系统维护").Seal()
	}

	var body syncAppPermissionsRequest
	if err := httpx.BindJSON(c, &body); err != nil {
		return err
	}
	if body.Permissions == nil {
		return errs.BadRequestError().AppendDetails("未提供权限列表")
	}
	items := *body.Permissions
	if len(items) > validation.MaxAppPermissionDefs {
		return errs.BadRequestError().AppendDetails("权限数量过多")
	}

	inputs := make([]userpermsvc.PermissionDefInput, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		value, err := validation.ParseAppPermissionValue(item.Permission, app.Namespace)
		if err != nil {
			return err
		}
		if err := validation.ValidatePermissionDescription(item.Description); err != nil {
			return err
		}
		if _, dup := seen[value]; dup {
			return errs.BadRequestError().AppendDetails(fmt.Sprintf("权限重复：%s", item.Permission))
		}
		seen[value] = struct{}{}
		inputs = append(inputs, userpermsvc.PermissionDefInput{
			Value:       value,
			Description: item.Description,
			Requestable: item.Requestable,
		})
	}

	result, err := userpermsvc.SyncAppPermissionDefs(c.Request.Context(), app.ID, app.Namespace, inputs)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, gin.H{
		"created":     result.Created,
		"updated":     result.Updated,
		"unchanged":   result.Unchanged,
		"deleted":     result.Deleted,
		"count":       len(result.Defs),
		"permissions": dto.DefsJSON(result.Defs, app.Namespace),
	})
	return nil
}
