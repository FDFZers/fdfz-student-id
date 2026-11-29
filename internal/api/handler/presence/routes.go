package presence

import (
	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/api/middleware"
)

// InitRoutes 注册在线状态接口：api 只保留自己与心跳，批量/他人查询放 internal。
func InitRoutes(api, internal *gin.RouterGroup) {
	a := api.Group("/presence")
	i := internal.Group("/presence")

	// 心跳支持用户令牌、OAuth 令牌和 OAuth 应用密钥，因此不在路由层强制 RequireToken。
	a.POST("/heartbeat", httpx.Wrap("在线心跳上报失败", heartbeatHandler))
	a.GET("", middleware.RequireToken(), httpx.Wrap("在线状态获取失败", getHandler))

	i.POST("/query", middleware.RequireToken(), httpx.Wrap("在线状态获取失败", queryHandler))
	i.GET("/:userID", middleware.RequireToken(), httpx.Wrap("在线状态获取失败", getHandler))
}
