package oauth

import (
	"context"
	"crypto/subtle"
	"strings"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	"fdfz-student-id/internal/platform/crypto"
	"fdfz-student-id/internal/platform/db"
	appsvc "fdfz-student-id/internal/service/app"
)

// AuthenticateClient 校验客户端身份；client_id 的值是应用 namespace，不是数字 app_id。
// 认证失败统一返回同一错误，防止 client_id 枚举。
func AuthenticateClient(
	ctx context.Context,
	appNamespace string,
	clientSecret string,
) (*model.OAuthApp, *errs.Error) {
	if appNamespace == "" {
		return nil, errs.InvalidTokenError().AppendDetails("客户端认证失败").Seal()
	}

	app, err := FindAppByClientID(ctx, appNamespace)
	if err != nil {
		return nil, err
	}
	if app == nil || app.Status != model.AppStatusActive {
		return nil, errs.InvalidTokenError().AppendDetails("客户端认证失败").Seal()
	}

	if app.ClientType.IsConfidential() {
		if clientSecret == "" || !verifyClientSecret(app, clientSecret) {
			return nil, errs.InvalidTokenError().AppendDetails("客户端认证失败").Seal()
		}
	}
	return app, nil
}

// FindAppByClientID 按 client_id 查询应用。client_id 只接受应用 namespace，不再把纯数字解析为 app_id。
func FindAppByClientID(ctx context.Context, clientID string) (*model.OAuthApp, *errs.Error) {
	return appsvc.GetAppByNamespace(ctx, strings.TrimSpace(clientID))
}

func verifyClientSecret(app *model.OAuthApp, secret string) bool {
	if !app.SecretHash.Valid || app.SecretHash.String == "" {
		return false
	}
	sum := crypto.HashSHA512(secret)
	return subtle.ConstantTimeCompare([]byte(sum), []byte(app.SecretHash.String)) == 1
}

// AppCanUseSecret 返回应用是否具备使用客户端密钥认证的基础能力（有效、未停用、持有密钥）。
func AppCanUseSecret(app *model.OAuthApp) bool {
	return app != nil &&
		app.Status == model.AppStatusActive &&
		app.SecretHash.Valid &&
		app.SecretHash.String != ""
}

// AppCanSendNotifications 返回应用是否具备发送通知的能力。
// 通知发送接口只接受客户端密钥认证，设备流客户端同样可以持有密钥。
func AppCanSendNotifications(app *model.OAuthApp) bool {
	return AppCanUseSecret(app)
}

// AppCanWriteStats 返回应用是否具备写入统计数据的能力；与通知一致，只要求有效密钥。
func AppCanWriteStats(app *model.OAuthApp) bool {
	return AppCanUseSecret(app)
}

// AppHasStats 返回应用当前是否存在可写入的统计项；仅用于授权页决定是否展示统计授权开关。
func AppHasStats(ctx context.Context, appID int64) (bool, *errs.Error) {
	var exists bool
	err := db.R.QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1 FROM stat_definitions
    WHERE app_id = $1 AND status = 'active' AND deleted_at IS NULL
)`, appID).Scan(&exists)
	if err != nil {
		return false, errs.CreatePGError(err, "统计数据", "Failed to check app stats")
	}
	return exists, nil
}

// AuthenticateClientWithSecret 强制校验客户端密钥，用于只接受服务端调用的接口。
// client_id 的值是应用 namespace，不是数字 app_id。
func AuthenticateClientWithSecret(
	ctx context.Context,
	appNamespace string,
	clientSecret string,
) (*model.OAuthApp, *errs.Error) {
	if appNamespace == "" || clientSecret == "" {
		return nil, errs.InvalidTokenError().AppendDetails("客户端认证失败").Seal()
	}

	app, err := FindAppByClientID(ctx, appNamespace)
	if err != nil {
		return nil, err
	}
	if !AppCanUseSecret(app) || !verifyClientSecret(app, clientSecret) {
		return nil, errs.InvalidTokenError().AppendDetails("客户端认证失败").Seal()
	}
	return app, nil
}
