package oauth

import (
	"context"
	"net/url"
	"slices"
	"time"

	"github.com/google/uuid"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	"fdfz-student-id/internal/platform/cfg"
	"fdfz-student-id/internal/platform/crypto"
	appsvc "fdfz-student-id/internal/service/app"
	usersvc "fdfz-student-id/internal/service/user"
)

const (
	maxStateLength = 512
)

// ---------------------------------------------------------------------------
// 授权请求
// ---------------------------------------------------------------------------

// AuthorizationParams 是授权请求参数，不要求 response_type 等协议字段；权限固定取自应用登记值。
type AuthorizationParams struct {
	ClientID      string
	RedirectURI   string
	State         string
	CodeChallenge string // 可选，提供时按 SHA-512 校验
}

// ConsentRequest 是暂存在 Redis 的确认请求，回调地址、code_challenge 与 state 以服务端记录为准。
type ConsentRequest struct {
	ID                  string    `json:"id"`
	UserID              int64     `json:"user_id"`
	AppID               int64     `json:"app_id"`
	RedirectURI         string    `json:"redirect_uri"`
	RedirectURIProvided bool      `json:"redirect_uri_provided"`
	State               string    `json:"state"`
	Permissions         []string  `json:"permissions"`
	AllowNotifications  bool      `json:"allow_notifications"`
	AllowStats          bool      `json:"allow_stats"`
	CodeChallenge       string    `json:"code_challenge"`
	CreatedAt           time.Time `json:"created_at"`
}

// AuthorizationResult 是一次授权决策的结果。
type AuthorizationResult struct {
	RedirectTo         string
	Approved           bool
	App                *model.OAuthApp
	Permissions        []string
	AllowNotifications bool
	AllowStats         bool
}

type AuthorizationPreview struct {
	RequestID                string           `json:"request_id"`
	ExpiresIn                int64            `json:"expires_in"`
	App                      *appsvc.AppInfo  `json:"app"`
	RedirectURI              string           `json:"redirect_uri"`
	State                    string           `json:"state"`
	Permissions              []PermissionInfo `json:"permissions"`
	NotificationsAvailable   bool             `json:"notifications_available"`
	AllowNotifications       bool             `json:"allow_notifications"`
	UserNotificationsEnabled bool             `json:"user_notifications_enabled"`
	StatsAvailable           bool             `json:"stats_available"`
	AllowStats               bool             `json:"allow_stats"`
	// ExperienceAvailable 表示管理员已允许该应用调整用户经验；没有用户级开关，授权有效期内即可生效。
	ExperienceAvailable bool `json:"experience_available"`
	AlreadyAuthorized   bool `json:"already_authorized"`
}

// ---------------------------------------------------------------------------
// 预览
// ---------------------------------------------------------------------------

// PreviewAuthorization 返回授权确认页预览，并把确认请求写入 Redis。
func PreviewAuthorization(
	ctx context.Context,
	userID int64,
	params AuthorizationParams,
) (*AuthorizationPreview, *errs.Error) {
	app, err := FindAppByClientID(ctx, params.ClientID)
	if err != nil {
		return nil, err
	}
	if app == nil {
		return nil, errs.BadRequestError().AppendDetails("应用不存在")
	}
	if app.Status != model.AppStatusActive {
		return nil, errs.IllegalStateError().AppendDetails("应用已停用")
	}
	if app.ClientType.IsDevice() {
		return nil, errs.BadRequestError().AppendDetails("该应用仅支持设备授权流程")
	}

	redirectURI, err := resolveRedirectURI(app, params.RedirectURI)
	if err != nil {
		return nil, err
	}

	if len(params.State) > maxStateLength {
		return nil, errs.BadRequestError().AppendDetails("state 参数过长")
	}

	permissions, err := ResolveRequestedPermissions(app)
	if err != nil {
		return nil, err
	}

	if !crypto.ValidCodeChallenge(params.CodeChallenge) {
		return nil, errs.BadRequestError().AppendDetails("code_challenge 格式错误")
	}
	if !app.ClientType.IsConfidential() && params.CodeChallenge == "" {
		return nil, errs.BadRequestError().AppendDetails("公开客户端必须使用 PKCE（code_challenge）")
	}

	infos, err := ResolvePermissionInfos(ctx, userID, permissions)
	if err != nil {
		return nil, err
	}

	// 已有覆盖全部可授予权限的有效授权时前端可跳过确认页；应用可发通知但用户尚未允许时仍需确认。
	existing, err := getAuthorizationByUserApp(ctx, userID, app.ID)
	if err != nil {
		return nil, err
	}
	notificationsAvailable := AppCanSendNotifications(app)
	allowNotifications := existing != nil && existing.AllowNotifications
	statsAvailable := false
	if AppCanWriteStats(app) {
		statsAvailable, err = AppHasStats(ctx, app.ID)
		if err != nil {
			return nil, err
		}
	}
	allowStats := statsAvailable && existing != nil && existing.AllowStats

	usr, err := usersvc.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if usr == nil {
		return nil, errs.NotFoundError().AppendDetails("用户不存在")
	}
	userNotificationsEnabled := usr.AppNotificationsEnabled

	alreadyAuthorized := false
	if existing != nil && existing.Status == model.AppAuthStatusActive {
		granted := GrantedPermissions(infos)
		alreadyAuthorized = len(granted) > 0
		for _, permission := range granted {
			if !slices.Contains(existing.Permissions, permission) {
				alreadyAuthorized = false
				break
			}
		}
		if alreadyAuthorized && notificationsAvailable && !allowNotifications {
			alreadyAuthorized = false
		}
		if alreadyAuthorized && statsAvailable && !allowStats {
			alreadyAuthorized = false
		}
	}

	request := &ConsentRequest{
		ID:                  uuid.NewString(),
		UserID:              userID,
		AppID:               app.ID,
		RedirectURI:         redirectURI,
		RedirectURIProvided: params.RedirectURI != "",
		State:               params.State,
		Permissions:         permissions,
		AllowNotifications:  allowNotifications,
		AllowStats:          allowStats,
		CodeChallenge:       params.CodeChallenge,
		CreatedAt:           time.Now(),
	}
	if err := SaveConsentRequest(ctx, request); err != nil {
		return nil, err
	}

	return &AuthorizationPreview{
		RequestID:                request.ID,
		ExpiresIn:                int64(cfg.C.OAuthConsentRequestTTL / time.Second),
		App:                      appsvc.AppJSON(app),
		RedirectURI:              redirectURI,
		State:                    params.State,
		Permissions:              infos,
		NotificationsAvailable:   notificationsAvailable,
		AllowNotifications:       allowNotifications,
		UserNotificationsEnabled: userNotificationsEnabled,
		StatsAvailable:           statsAvailable,
		AllowStats:               allowStats,
		ExperienceAvailable:      app.ExperienceEnabled,
		AlreadyAuthorized:        alreadyAuthorized,
	}, nil
}

// ---------------------------------------------------------------------------
// 确认
// ---------------------------------------------------------------------------

// ApproveAuthorization 处理同意/拒绝并返回客户端回调地址；授予应用登记的全部可授予权限。
// allowNotifications 为用户本次是否允许应用发送通知；allowStats 为是否允许更新统计数据；
// 为 nil 时沿用预览时记录的默认值。
func ApproveAuthorization(
	ctx context.Context,
	userID int64,
	requestID string,
	approve bool,
	allowNotifications *bool,
	allowStats *bool,
) (*AuthorizationResult, *errs.Error) {
	request, err := TakeConsentRequest(ctx, requestID)
	if err != nil {
		return nil, err
	}
	if request == nil {
		return nil, errs.NotFoundError().AppendDetails("授权请求不存在或已过期")
	}
	if request.UserID != userID {
		return nil, errs.PermissionDeniedError().AppendDetails("授权请求不属于当前用户").Seal()
	}

	app, err := appsvc.GetAppByID(ctx, request.AppID)
	if err != nil {
		return nil, err
	}
	if app == nil {
		return nil, errs.NotFoundError().AppendDetails("应用不存在")
	}
	if app.Status != model.AppStatusActive {
		return nil, errs.IllegalStateError().AppendDetails("应用已停用")
	}
	if err := ValidatePermissionsAgainstApp(app, request.Permissions); err != nil {
		return nil, errs.ConflictError().AppendDetails("应用申请权限已变更，请重新授权")
	}
	if !app.ClientType.IsConfidential() && request.CodeChallenge == "" {
		return nil, errs.ConflictError().AppendDetails("应用已改为公开客户端，请使用 PKCE 重新授权")
	}
	if resolved, err := resolveRedirectURI(app, request.RedirectURI); err != nil || resolved != request.RedirectURI {
		return nil, errs.ConflictError().AppendDetails("应用回调地址已变更，请重新授权")
	}

	if !approve {
		redirectTo, err := buildRedirectURL(request.RedirectURI, url.Values{
			"error":             {"access_denied"},
			"error_description": {"用户拒绝了授权"},
			"state":             {request.State},
		})
		if err != nil {
			return nil, err
		}
		return &AuthorizationResult{RedirectTo: redirectTo}, nil
	}

	infos, err := ResolvePermissionInfos(ctx, userID, request.Permissions)
	if err != nil {
		return nil, err
	}
	granted := GrantedPermissions(infos)

	// 应用无客户端密钥时即使请求允许也强制关闭。
	allowed := request.AllowNotifications
	if allowNotifications != nil {
		allowed = *allowNotifications
	}
	allowed = allowed && AppCanSendNotifications(app)

	allowedStats := request.AllowStats
	if allowStats != nil {
		allowedStats = *allowStats
	}
	allowedStats = allowedStats && AppCanWriteStats(app)

	code, err := createAuthorizationAndCode(ctx, request, granted, allowed, allowedStats)
	if err != nil {
		return nil, err
	}

	redirectTo, err := buildRedirectURL(request.RedirectURI, url.Values{
		"code":  {code},
		"state": {request.State},
	})
	if err != nil {
		return nil, err
	}
	return &AuthorizationResult{
		RedirectTo:         redirectTo,
		Approved:           true,
		App:                app,
		Permissions:        granted,
		AllowNotifications: allowed,
		AllowStats:         allowedStats,
	}, nil
}

// createAuthorizationAndCode 更新授权并写入一次性授权码，授权码只保存 SHA-512 哈希。
func createAuthorizationAndCode(
	ctx context.Context,
	request *ConsentRequest,
	permissions []string,
	allowNotifications bool,
	allowStats bool,
) (string, *errs.Error) {
	if permissions == nil {
		permissions = []string{}
	}

	authID, err := upsertAuthorization(ctx, request.UserID, request.AppID, permissions, allowNotifications, allowStats)
	if err != nil {
		return "", err
	}

	code, err := storeAuthorizationCode(ctx, &authorizationCode{
		AppID:               request.AppID,
		AuthID:              authID,
		UserID:              request.UserID,
		RedirectURI:         request.RedirectURI,
		RedirectURIProvided: request.RedirectURIProvided,
		CodeChallenge:       request.CodeChallenge,
		ExpiresAt:           time.Now().Add(cfg.C.OAuthCodeTTL),
	})
	if err != nil {
		return "", err
	}
	return code, nil
}

// ---------------------------------------------------------------------------
// 回调地址
// ---------------------------------------------------------------------------

// resolveRedirectURI 校验回调地址与应用登记值完全一致。
func resolveRedirectURI(app *model.OAuthApp, requested string) (string, *errs.Error) {
	if requested == "" {
		switch len(app.RedirectURIs) {
		case 0:
			return "", errs.BadRequestError().AppendDetails("应用未配置回调地址")
		case 1:
			return app.RedirectURIs[0], nil
		default:
			return "", errs.BadRequestError().AppendDetails("缺少 redirect_uri")
		}
	}
	if !slices.Contains(app.RedirectURIs, requested) {
		return "", errs.BadRequestError().AppendDetails("redirect_uri 未在应用登记的回调地址中")
	}
	return requested, nil
}

// buildRedirectURL 在回调地址上合并查询参数；回调地址不含 fragment，直接覆盖 RawQuery。
func buildRedirectURL(base string, values url.Values) (string, *errs.Error) {
	parsed, err := url.Parse(base)
	if err != nil {
		return "", errs.CreateAndLogInternalError(err, "Failed to parse oauth redirect uri").AppendDetails("回调地址格式错误")
	}
	query := parsed.Query()
	for key, items := range values {
		for _, item := range items {
			if item == "" {
				continue
			}
			query.Set(key, item)
		}
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}
