package app

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/authz"
	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	appsvc "fdfz-student-id/internal/service/app"
	permsvc "fdfz-student-id/internal/service/perm"
)

// managedApp 解析路径中的 appID 并校验应用管理权限。
func managedApp(c *gin.Context, write bool) (*model.OAuthApp, *errs.Error) {
	claims := httpx.MustGetClaims(c)

	var isGlobal, hasOwnedPermission bool
	if write {
		isGlobal = authz.IsGlobalAppAdmin(claims)
		hasOwnedPermission = permsvc.HasPermission(claims, permsvc.PermAppUpdate)
	} else {
		isGlobal = authz.IsGlobalAppReader(claims)
		hasOwnedPermission = permsvc.HasPermission(claims, permsvc.PermAppRead)
	}
	if !isGlobal && !hasOwnedPermission {
		return nil, errs.PermissionDeniedError().AppendDetails("权限不足").Seal()
	}

	a, err := httpx.ResolveApp(c)
	if err != nil {
		return nil, err
	}
	if !isGlobal && a.OwnerUserID != claims.UserID {
		return nil, errs.PermissionDeniedError().AppendDetails("权限不足").Seal()
	}
	return a, nil
}

func respondApp(c *gin.Context, a *model.OAuthApp) {
	c.JSON(http.StatusOK, appsvc.AppJSON(a))
}
