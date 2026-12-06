package notification

import (
	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/api/middleware"
	permsvc "fdfz-student-id/internal/service/perm"
)

// InitRoutes 注册站内/即时通知与统一通知发送路由：api 组只操作自己的通知，internal 组承载统一发送与全部通知搜索。
func InitRoutes(api, internal *gin.RouterGroup) {
	self := api.Group("/notifications")
	self.GET("", middleware.RequirePermission(permsvc.PermNotificationRead), httpx.Wrap("通知列表获取失败", listHandler))
	self.GET("/instant", middleware.RequirePermission(permsvc.PermNotificationRead), httpx.Wrap("即时通知获取失败", instantHandler))
	self.POST("/send", httpx.Wrap("通知发送失败", appSendHandler))
	self.GET("/:notificationID", middleware.RequirePermission(permsvc.PermNotificationRead), httpx.Wrap("通知获取失败", getHandler))
	self.PUT("/read-all", middleware.RequirePermission(permsvc.PermNotificationWrite), httpx.Wrap("通知全部标记已读失败", markAllReadHandler))
	self.PUT("/:notificationID/read", middleware.RequirePermission(permsvc.PermNotificationWrite), httpx.Wrap("通知标记已读失败", markReadHandler))
	self.DELETE("/:notificationID", middleware.RequirePermission(permsvc.PermNotificationWrite), httpx.Wrap("通知删除失败", deleteHandler))

	internal.POST("/notifications/send", middleware.RequirePermission(permsvc.PermNotificationsSend), httpx.Wrap("通知发送失败", sendHandler))
	internal.POST("/notifications/ticket", httpx.Wrap("工单通知发送失败", ticketSendHandler))
	internal.GET("/notifications/search/info", middleware.RequirePermission(permsvc.PermNotificationsRead), httpx.Wrap("通知搜索信息获取失败", notificationSearchInfoHandler))
	internal.POST("/notifications/search/query", middleware.RequirePermission(permsvc.PermNotificationsRead), httpx.Wrap("通知搜索失败", notificationSearchQueryHandler))
}
