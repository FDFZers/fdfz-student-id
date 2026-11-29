package oauth

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/platform/db"
	oauthsvc "fdfz-student-id/internal/service/oauth"
)

type tokenRequest struct {
	Code         string `json:"code"`
	CodeVerifier string `json:"code_verifier"` // 可选，授权时使用了 PKCE 才需要
	RedirectURI  string `json:"redirect_uri"`  // 发起授权时显式传了 redirect_uri 的话必须原样回传
}

func tokenHandler(c *gin.Context) *errs.Error {
	var req tokenRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		return err
	}

	appNamespace, clientSecret, err := httpx.AppBasicAuth(c)
	if err != nil {
		return err
	}
	app, err := oauthsvc.AuthenticateClient(c.Request.Context(), appNamespace, clientSecret)
	if err != nil {
		return err
	}

	response, err := oauthsvc.ExchangeAuthorizationCode(c.Request.Context(), app, req.Code, req.CodeVerifier, req.RedirectURI)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, response)
	return nil
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

func refreshHandler(c *gin.Context) *errs.Error {
	var req refreshRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		return err
	}

	appNamespace, clientSecret, err := httpx.AppBasicAuth(c)
	if err != nil {
		return err
	}
	app, err := oauthsvc.AuthenticateClient(c.Request.Context(), appNamespace, clientSecret)
	if err != nil {
		return err
	}

	response, err := oauthsvc.ExchangeRefreshToken(c.Request.Context(), db.R, app, req.RefreshToken)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, response)
	return nil
}

type deviceTokenRequest struct {
	DeviceCode string `json:"device_code"`
}

func deviceTokenHandler(c *gin.Context) *errs.Error {
	var req deviceTokenRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		return err
	}

	appNamespace, clientSecret, err := httpx.AppBasicAuth(c)
	if err != nil {
		return err
	}
	app, err := oauthsvc.AuthenticateClient(c.Request.Context(), appNamespace, clientSecret)
	if err != nil {
		return err
	}

	response, err := oauthsvc.ExchangeDeviceCode(c.Request.Context(), app, req.DeviceCode)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, response)
	return nil
}

type revokeRequest struct {
	RefreshToken string `json:"refresh_token"`
}

func revokeHandler(c *gin.Context) *errs.Error {
	var req revokeRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		return err
	}

	appNamespace, clientSecret, err := httpx.AppBasicAuth(c)
	if err != nil {
		return err
	}
	app, err := oauthsvc.AuthenticateClient(c.Request.Context(), appNamespace, clientSecret)
	if err != nil {
		return err
	}

	if err := oauthsvc.RevokeRefreshToken(c.Request.Context(), app, req.RefreshToken); err != nil {
		return err
	}

	httpx.RespondOK(c)
	return nil
}
