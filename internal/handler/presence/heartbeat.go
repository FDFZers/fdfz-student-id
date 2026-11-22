package presence

import (
	"net/http"
	"strconv"
	"strings"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	appsvc "fdfz-student-id/internal/service/app"
	oauthsvc "fdfz-student-id/internal/service/oauth"
	presencesvc "fdfz-student-id/internal/service/presence"
	"fdfz-student-id/internal/util/handling"

	"github.com/gin-gonic/gin"
)

type heartbeatRequest struct {
	UserID       int64  `json:"user_id"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

type heartbeatActor struct {
	UserID int64
	AppID  int64
}

func heartbeatHandler(c *gin.Context) *errs.Error {
	actor, err := resolveHeartbeatActor(c)
	if err != nil {
		return err
	}

	if err := handling.EnsureUserExists(c, actor.UserID); err != nil {
		return err
	}

	if _, err := presencesvc.Heartbeat(c.Request.Context(), actor.UserID, actor.AppID); err != nil {
		return err
	}

	// 心跳是通知型接口，不返回状态数据。
	c.JSON(http.StatusOK, gin.H{})
	return nil
}

// resolveHeartbeatActor 解析三种认证方式：
//  1. Bearer 用户令牌 / OAuth 令牌；
//  2. HTTP Basic 应用密钥 + body user_id；
//  3. body client_id / client_secret + user_id（兼容项目已有应用接口风格）。
func resolveHeartbeatActor(c *gin.Context) (*heartbeatActor, *errs.Error) {
	authHeader := c.GetHeader("Authorization")
	bearer := strings.HasPrefix(authHeader, "Bearer ")
	basic := strings.HasPrefix(authHeader, "Basic ")

	if bearer {
		claims := handling.GetClaimsOrNil(c)
		if claims == nil {
			return nil, errs.InvalidTokenError().AppendDetails("令牌无效")
		}
		return actorFromToken(claims)
	}

	if authHeader != "" && !basic {
		return nil, errs.InvalidTokenError().AppendDetails("认证方式不受支持")
	}

	if basic {
		clientID, clientSecret, ok := c.Request.BasicAuth()
		if !ok {
			return nil, errs.InvalidTokenError().AppendDetails("客户端认证失败")
		}
		var req heartbeatRequest
		if err := handling.BindJSON(c, &req); err != nil {
			return nil, err
		}
		return actorFromSecret(c, clientID, clientSecret, req.UserID)
	}

	// 浏览器可能通过 access_token Cookie 携带用户令牌。
	if claims := handling.GetClaimsOrNil(c); claims != nil {
		return actorFromToken(claims)
	}

	var req heartbeatRequest
	if err := handling.BindJSON(c, &req); err != nil {
		return nil, err
	}
	return actorFromSecret(c, req.ClientID, req.ClientSecret, req.UserID)
}

func actorFromToken(claims *model.RegisteredTokenClaims) (*heartbeatActor, *errs.Error) {
	switch claims.TokenType {
	case model.TokenTypeUser:
		return &heartbeatActor{UserID: claims.UserID, AppID: appsvc.CoreAppID}, nil
	case model.TokenTypeOAuth:
		if !claims.AppID.Valid {
			return nil, errs.InvalidTokenError().AppendDetails("令牌缺少应用信息")
		}
		appID, e := strconv.ParseInt(claims.AppID.String, 10, 64)
		if e != nil || appID <= 0 {
			return nil, errs.InvalidTokenError().AppendDetails("令牌应用信息无效")
		}
		return &heartbeatActor{UserID: claims.UserID, AppID: appID}, nil
	default:
		return nil, errs.InvalidTokenError().AppendDetails("令牌类型错误")
	}
}

func actorFromSecret(c *gin.Context, clientID, clientSecret string, userID int64) (*heartbeatActor, *errs.Error) {
	if userID <= 0 {
		return nil, errs.BadRequestError().AppendDetails("用户 ID 格式错误")
	}
	app, err := oauthsvc.AuthenticateClientWithSecret(c.Request.Context(), clientID, clientSecret)
	if err != nil {
		return nil, err
	}
	if err := presencesvc.EnsureAppAccess(c.Request.Context(), app, userID); err != nil {
		return nil, err
	}
	return &heartbeatActor{UserID: userID, AppID: app.ID}, nil
}
