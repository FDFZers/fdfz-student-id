package app

import (
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/platform/db"
	appsvc "fdfz-student-id/internal/service/app"
	filestoresvc "fdfz-student-id/internal/service/filestore"
	permsvc "fdfz-student-id/internal/service/perm"
)

// deleteAppHandler 删除应用：全局 apps.delete 可删除任意应用，应用所有者凭 app.delete 删除自己的应用。
func deleteAppHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)
	a, err := httpx.ResolveApp(c)
	if err != nil {
		return err
	}

	isGlobal := permsvc.HasPermission(claims, permsvc.PermAppsDelete)
	isOwner := a.OwnerUserID == claims.UserID && permsvc.HasPermission(claims, permsvc.PermAppDelete)
	if !isGlobal && !isOwner {
		return errs.PermissionDeniedError().AppendDetails("权限不足").Seal()
	}
	if a.Namespace == appsvc.CoreNamespace {
		return errs.IllegalStateError().AppendDetails("核心应用不允许删除").Seal()
	}

	deleted, err := appsvc.DeleteApp(c.Request.Context(), db.R, a.ID)
	if err != nil {
		return err
	}

	if err := filestoresvc.DeleteFile(c.Request.Context(), appIconSlug(deleted.ID)); err != nil && err.HTTPCode != http.StatusNotFound {
		slog.Warn("Failed to delete app icon file",
			"app_id", deleted.ID, "slug", appIconSlug(deleted.ID), "error", err.Info.Error)
	}

	httpx.RespondOK(c)
	return nil
}
