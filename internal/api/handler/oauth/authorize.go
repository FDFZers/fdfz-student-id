package oauth

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	notificationsvc "fdfz-student-id/internal/service/notifications"
	oauthsvc "fdfz-student-id/internal/service/oauth"
)

// authorizePreviewHandler 校验授权请求并返回确认页所需的详情；权限固定取自应用登记值。
func authorizePreviewHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)

	preview, err := oauthsvc.PreviewAuthorization(c.Request.Context(), claims.UserID, oauthsvc.AuthorizationParams{
		ClientID:      c.Query("client_id"),
		RedirectURI:   c.Query("redirect_uri"),
		State:         c.Query("state"),
		CodeChallenge: c.Query("code_challenge"),
	})
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, preview)
	return nil
}

// authorizeDecisionRequest 提交授权决策；授予应用登记的全部可授予权限。
type authorizeDecisionRequest struct {
	RequestID          string `json:"request_id"`
	Approve            *bool  `json:"approve"`
	AllowNotifications *bool  `json:"allow_notifications"` // 可选，缺省沿用预览页的默认值
	AllowStats         *bool  `json:"allow_stats"`         // 可选，缺省沿用预览页的默认值
}

// authorizeDecisionHandler 处理用户的同意/拒绝操作，返回客户端回调地址。
func authorizeDecisionHandler(c *gin.Context) *errs.Error {
	var req authorizeDecisionRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		return err
	}
	if req.RequestID == "" {
		return errs.BadRequestError().AppendDetails("缺少授权请求 ID")
	}
	if req.Approve == nil {
		return errs.BadRequestError().AppendDetails("缺少授权决定")
	}

	claims := httpx.MustGetClaims(c)

	result, err := oauthsvc.ApproveAuthorization(
		c.Request.Context(), claims.UserID, req.RequestID, *req.Approve, req.AllowNotifications, req.AllowStats,
	)
	if err != nil {
		return err
	}

	if result.Approved && result.App != nil {
		notificationsvc.ToUser(c.Request.Context(), claims.UserID, notificationsvc.NewOAuthAuthorizedMessage(
			result.App.Name, result.Permissions, result.AllowNotifications,
		))
	}

	c.JSON(http.StatusOK, gin.H{"redirect_to": result.RedirectTo})
	return nil
}
