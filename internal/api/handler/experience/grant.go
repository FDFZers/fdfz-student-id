package experience

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	experiencesvc "fdfz-student-id/internal/service/experience"
	notificationsvc "fdfz-student-id/internal/service/notifications"
	oauthsvc "fdfz-student-id/internal/service/oauth"
	"fdfz-student-id/internal/validation"
)

type grantRequest struct {
	Amount int64  `json:"amount"`
	Reason string `json:"reason"`
}

// grantHandler 从 Authorization 头校验应用密钥，并校验管理员开关与用户授权后增加用户经验。
func grantHandler(c *gin.Context) *errs.Error {
	userID, err := httpx.ParseID(c, "userID", "用户")
	if err != nil {
		return err
	}

	clientID, clientSecret, ok := c.Request.BasicAuth()
	if !ok {
		return errs.InvalidTokenError().AppendDetails("客户端认证失败").Seal()
	}
	app, err := oauthsvc.AuthenticateClientWithSecret(c.Request.Context(), clientID, clientSecret)
	if err != nil {
		return err
	}

	var req grantRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		return err
	}
	if req.Amount <= 0 {
		return errs.BadRequestError().AppendDetails("经验值必须为正整数")
	}
	if req.Amount > experiencesvc.MaxGrantAmount {
		return errs.BadRequestError().AppendDetails("单次增加的经验值过大")
	}
	reason := strings.Join(strings.Fields(req.Reason), " ")
	if err := validation.ValidateExperienceReason(reason); err != nil {
		return err
	}
	if err := experiencesvc.TryAcquireGrantRateLimit(c.Request.Context(), app.ID, userID); err != nil {
		return err
	}
	if err := httpx.EnsureUserExists(c, userID); err != nil {
		return err
	}
	if err := experiencesvc.EnsureWriteConsent(c.Request.Context(), app, userID); err != nil {
		return err
	}

	view, err := experiencesvc.GrantByApp(c.Request.Context(), app, userID, req.Amount, reason)
	if err != nil {
		return err
	}

	// 经验变动是用户已授权应用的账户变更反馈，直接走即时通知，不受应用通知开关影响。
	notificationsvc.ToUserInstantFromApp(c.Request.Context(), app, userID,
		notificationsvc.NewExperienceChangedMessage(req.Amount, reason))

	c.JSON(http.StatusOK, view)
	return nil
}
