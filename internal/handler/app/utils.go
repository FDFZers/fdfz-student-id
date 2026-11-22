package app

import (
	"net/http"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	permsvc "fdfz-student-id/internal/service/perm"
	"fdfz-student-id/internal/util/handling"

	"github.com/gin-gonic/gin"
)

// managedApp 解析路径中的 appID 并校验应用管理权限。
func managedApp(c *gin.Context, write bool) (*model.OAuthApp, *errs.Error) {
	claims := handling.MustGetClaims(c)

	var isGlobal, hasOwnedPermission bool
	if write {
		isGlobal = handling.IsGlobalAppAdmin(claims)
		hasOwnedPermission = permsvc.HasPermission(claims, permsvc.PermAppUpdate)
	} else {
		isGlobal = handling.IsGlobalAppReader(claims)
		hasOwnedPermission = permsvc.HasPermission(claims, permsvc.PermAppRead)
	}
	if !isGlobal && !hasOwnedPermission {
		return nil, errs.PermissionDeniedError().AppendDetails("权限不足").Seal()
	}

	a, err := handling.ResolveApp(c)
	if err != nil {
		return nil, err
	}
	if !isGlobal && a.OwnerUserID != claims.UserID {
		return nil, errs.PermissionDeniedError().AppendDetails("权限不足").Seal()
	}
	return a, nil
}

func respondApp(c *gin.Context, a *model.OAuthApp) {
	c.JSON(http.StatusOK, handling.AppJSON(a))
}
