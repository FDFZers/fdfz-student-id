package experience

import (
	"context"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	"fdfz-student-id/internal/platform/db"
)

// EnsureWriteConsent 判断应用能否增加指定用户的经验。
// 要求管理员已开启该应用的经验设置权限，且用户当前仍对该应用有有效授权。
func EnsureWriteConsent(ctx context.Context, app *model.OAuthApp, userID int64) *errs.Error {
	if app == nil {
		return errs.InvalidTokenError().AppendDetails("客户端认证失败").Seal()
	}
	if !app.ExperienceEnabled {
		return errs.ForbiddenError().AppendDetails("管理员未开启该应用的经验设置权限").Seal()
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
		return errs.CreatePGError(err, "经验授权", "Failed to check app experience authorization")
	}
	if !allowed {
		return errs.ForbiddenError().AppendDetails("用户未授权该应用").Seal()
	}
	return nil
}
