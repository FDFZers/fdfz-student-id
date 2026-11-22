package presence

import (
	"fdfz-student-id/internal/middleware"
	"fdfz-student-id/internal/util/handling"

	"github.com/gin-gonic/gin"
)

// InitRoutes 注册在线状态接口。
func InitRoutes(api *gin.RouterGroup) {
	g := api.Group("/presence")

	// 心跳支持用户令牌、OAuth 令牌和 OAuth 应用密钥，因此不在路由层强制 RequireToken。
	g.POST("/heartbeat", handling.Wrap("在线心跳上报失败", heartbeatHandler))
	g.POST("/query", middleware.RequireToken(), handling.Wrap("在线状态获取失败", queryHandler))
	g.GET("/:userID", middleware.RequireToken(), handling.Wrap("在线状态获取失败", getHandler))
}
