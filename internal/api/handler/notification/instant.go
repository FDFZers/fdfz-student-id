package notification

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	notificationsvc "fdfz-student-id/internal/service/notifications"
)

// selfInstantNotification 是即时通知对接收方的视图：只有摘要，没有 Markdown 正文。
type selfInstantNotification struct {
	ID           int64          `json:"id"`
	Source       string         `json:"source"`
	SourceName   string         `json:"source_name"`
	AppID        *int64         `json:"app_id"`
	AppName      string         `json:"app_name,omitempty"`
	AppNamespace string         `json:"app_namespace,omitempty"`
	Icon         string         `json:"icon"`
	Title        string         `json:"title"`
	Desc         string         `json:"desc"`
	Ext          map[string]any `json:"ext"`
	CreatedAt    time.Time      `json:"created_at"`
}

func selfInstantNotificationJSON(notification *model.InstantNotification) *selfInstantNotification {
	view := &selfInstantNotification{
		ID:         notification.ID,
		Source:     "admin",
		SourceName: "管理员",
		Icon:       notification.Icon,
		Title:      notification.Title,
		Desc:       notification.Desc,
		Ext:        notification.Ext,
		CreatedAt:  notification.CreatedAt,
	}
	if notification.AppID.Valid {
		appID := notification.AppID.Int64
		view.Source = "app"
		view.SourceName = notification.AppName
		if view.SourceName == "" {
			view.SourceName = notification.AppNamespace
		}
		if view.SourceName == "" {
			view.SourceName = "应用"
		}
		view.AppID = &appID
		view.AppName = notification.AppName
		view.AppNamespace = notification.AppNamespace
	}
	return view
}

// instantHandler 取走当前用户全部待展示的即时通知；读取即消费，不再进入收件箱。
func instantHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)

	notifications, err := notificationsvc.TakeInstant(c.Request.Context(), claims.UserID)
	if err != nil {
		return err
	}

	data := make([]*selfInstantNotification, 0, len(notifications))
	for _, notification := range notifications {
		data = append(data, selfInstantNotificationJSON(notification))
	}

	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{
		"count": len(data),
		"data":  data,
	})
	return nil
}
