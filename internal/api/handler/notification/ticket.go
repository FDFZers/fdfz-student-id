package notification

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	notificationsvc "fdfz-student-id/internal/service/notifications"
	oauthsvc "fdfz-student-id/internal/service/oauth"
)

const ticketNotificationNamespace = "ffhub_ticket"

// ticketSendRequest 是工单服务内部发送通知的请求体；来源固定为 FFHub 工单应用。
type ticketSendRequest struct {
	UserID   int64          `json:"user_id"`
	Channels []string       `json:"channels"`
	Icon     string         `json:"icon"`
	Title    string         `json:"title"`
	Desc     string         `json:"desc"`
	Content  string         `json:"content"`
	Ext      map[string]any `json:"ext"`
}

// ticketSendHandler 不做用户应用授权校验：这是系统工单通知，来源固定为 FFHub 工单。
func ticketSendHandler(c *gin.Context) *errs.Error {
	namespace, secret, err := httpx.AppBasicAuth(c)
	if err != nil {
		return err
	}
	app, err := oauthsvc.AuthenticateClientWithSecret(c.Request.Context(), namespace, secret)
	if err != nil {
		return err
	}
	if app == nil || !strings.EqualFold(app.Namespace, ticketNotificationNamespace) {
		return errs.ForbiddenError().AppendDetails("工单通知密钥错误").Seal()
	}

	var req ticketSendRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		return err
	}
	if req.UserID <= 0 {
		return errs.BadRequestError().AppendDetails("用户 ID 格式错误")
	}
	if err := httpx.EnsureUserExists(c, req.UserID); err != nil {
		return err
	}

	channels := []model.NotificationChannel{model.NotificationChannelInapp, model.NotificationChannelInstant}
	if len(req.Channels) > 0 {
		channels, err = notificationsvc.ParseChannels(req.Channels)
		if err != nil {
			return err
		}
	}

	msg := notificationsvc.NewMarkdownMessage(req.Title, req.Desc, req.Content, req.Ext)
	msg.AppID = app.ID
	msg.Icon = req.Icon

	target, err := notificationsvc.ResolveTarget(c.Request.Context(), notificationsvc.Target{UserID: req.UserID}, channels)
	if err != nil {
		return err
	}
	result, err := notificationsvc.Send(c.Request.Context(), target, msg, channels)
	if err != nil {
		return err
	}

	var notificationID, instantNotificationID *int64
	if result.Notification != nil {
		notificationID = &result.Notification.ID
	}
	if result.Instant != nil {
		instantNotificationID = &result.Instant.ID
	}
	c.JSON(http.StatusOK, gin.H{
		"notification_id":         notificationID,
		"instant_notification_id": instantNotificationID,
		"channels":                notificationsvc.ChannelStrings(result.Channels),
	})
	return nil
}
