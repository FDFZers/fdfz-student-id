package app

import (
	"context"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	"fdfz-student-id/internal/platform/db"
	appsvc "fdfz-student-id/internal/service/app"
	oauthsvc "fdfz-student-id/internal/service/oauth"
	userpermsvc "fdfz-student-id/internal/service/userperm"
)

type appPermissionGrant struct {
	App         string   `json:"app"`         // 目标应用命名空间
	Role        string   `json:"role"`        // 目标组名
	Permissions []string `json:"permissions"` // 完整权限模式，必须属于当前应用
}

type appPermissionGrantsRequest struct {
	Grants []appPermissionGrant `json:"grants"`
}

// grantAppPermissionsHandler 允许任意 OAuth 应用用客户端密钥把自己的权限授予：
//   - 本应用自己的任意用户组；
//   - 其他应用的公开用户组（is_public=true）。
//
// 权限模式必须属于当前应用的命名空间；核心应用不允许调用。
func grantAppPermissionsHandler(c *gin.Context) *errs.Error {
	namespace, secret, err := httpx.AppBasicAuth(c)
	if err != nil {
		return err
	}
	app, err := oauthsvc.AuthenticateClientWithSecret(c.Request.Context(), namespace, secret)
	if err != nil {
		return err
	}
	if app == nil {
		return errs.InvalidTokenError().AppendDetails("客户端认证失败").Seal()
	}
	if app.Namespace == appsvc.CoreNamespace {
		return errs.ForbiddenError().AppendDetails("核心应用的权限由系统维护").Seal()
	}

	var req appPermissionGrantsRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		return err
	}
	if len(req.Grants) == 0 {
		return errs.BadRequestError().AppendDetails("未提供授权")
	}
	if len(req.Grants) > 20 {
		return errs.BadRequestError().AppendDetails("授权条目过多")
	}

	batches := make([]userpermsvc.RolePermissionBatch, 0, len(req.Grants))
	for _, item := range req.Grants {
		if item.App == "" || item.Role == "" {
			return errs.BadRequestError().AppendDetails("未提供目标应用或用户组")
		}
		if len(item.Permissions) == 0 {
			return errs.BadRequestError().AppendDetails("未提供权限模式")
		}
		roleID, err := resolveGrantRole(c.Request.Context(), app.ID, item.App, item.Role)
		if err != nil {
			return err
		}
		grants := make([]*model.RolePermission, 0, len(item.Permissions))
		for _, permission := range item.Permissions {
			grants = append(grants, &model.RolePermission{Permission: permission})
		}
		batches = append(batches, userpermsvc.RolePermissionBatch{RoleID: roleID, Grants: grants})
	}
	if err := userpermsvc.AddRolePermissionBatches(c.Request.Context(), app.Namespace, batches); err != nil {
		return err
	}

	c.JSON(http.StatusOK, gin.H{"grants": req.Grants})
	return nil
}

func resolveGrantRole(ctx context.Context, sourceAppID int64, targetNamespace, roleName string) (int64, *errs.Error) {
	targetApp, err := appsvc.GetAppByNamespace(ctx, targetNamespace)
	if err != nil {
		return 0, err
	}
	if targetApp == nil {
		return 0, errs.NotFoundError().AppendDetails("目标应用不存在")
	}

	var roleID int64
	var public bool
	if err := db.R.QueryRow(ctx, `
SELECT id, is_public FROM roles WHERE app_id = $1 AND name = $2`, targetApp.ID, roleName).
		Scan(&roleID, &public); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, errs.NotFoundError().AppendDetails("用户组不存在")
		}
		return 0, errs.CreatePGError(err, "用户组", "Failed to resolve role")
	}
	if targetApp.ID != sourceAppID && !public {
		return 0, errs.ForbiddenError().AppendDetails("跨应用授权只能选择公开用户组").Seal()
	}
	return roleID, nil
}
