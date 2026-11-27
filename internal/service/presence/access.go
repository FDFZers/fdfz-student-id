package presence

import (
	"context"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	"fdfz-student-id/internal/platform/db"
	appsvc "fdfz-student-id/internal/service/app"
)

// EnsureAppAccess 校验 OAuth 应用是否可以为指定用户上报心跳。
// 核心应用直接放行；其它应用要求用户当前仍对其有 active 授权。
func EnsureAppAccess(ctx context.Context, app *model.OAuthApp, userID int64) *errs.Error {
	if app == nil {
		return errs.InvalidTokenError().AppendDetails("客户端认证失败").Seal()
	}
	if app.Namespace == appsvc.CoreNamespace {
		return nil
	}

	var allowed bool
	err := db.R.QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1
    FROM oauth_authorizations a
    JOIN users u ON u.id = a.user_id
    WHERE a.user_id = $1
      AND a.app_id = $2
      AND a.status = 'active'
      AND u.deleted_at IS NULL
)
`, userID, app.ID).Scan(&allowed)
	if err != nil {
		return errs.CreatePGError(err, "在线状态授权", "Failed to check presence app authorization")
	}
	if !allowed {
		return errs.ForbiddenError().AppendDetails("用户未授权该应用上报在线状态").Seal()
	}
	return nil
}
