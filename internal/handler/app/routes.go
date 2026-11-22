package app

import (
	"fdfz-student-id/internal/middleware"
	permsvc "fdfz-student-id/internal/service/perm"
	"fdfz-student-id/internal/util/handling"

	"github.com/gin-gonic/gin"
)

// InitRoutes 注册 OAuth 应用管理路由。
func InitRoutes(api, internal *gin.RouterGroup) {
	group := internal.Group("/app")

	// 创建应用、停用/启用仅管理员可用；删除允许全局删除权限或应用所有者删除自己的应用。
	group.POST("", middleware.RequirePermission(permsvc.PermAppsCreate), handling.Wrap("OAuth 应用创建失败", createAppHandler))
	group.POST("/:appID/suspend", middleware.RequirePermission(permsvc.PermAppsSuspend), handling.Wrap("OAuth 应用停用失败", suspendAppHandler))
	group.POST("/:appID/activate", middleware.RequirePermission(permsvc.PermAppsSuspend), handling.Wrap("OAuth 应用启用失败", activateAppHandler))
	group.DELETE("/:appID", middleware.RequireToken(), handling.Wrap("OAuth 应用删除失败", deleteAppHandler))

	// 搜索、详情、修改、密钥与图标：管理员可操作全部应用，应用所有者可操作自己的应用。
	group.GET("/search/info", middleware.RequireToken(), handling.Wrap("应用搜索信息获取失败", appSearchInfoHandler))
	group.POST("/search/query", middleware.RequireToken(), handling.Wrap("应用搜索失败", appSearchQueryHandler))
	group.GET("/:appID", middleware.RequireToken(), handling.Wrap("OAuth 应用获取失败", getAppHandler))
	group.PATCH("/:appID", middleware.RequireToken(), handling.Wrap("OAuth 应用修改失败", updateAppHandler))
	group.POST("/:appID/secret/rotate", middleware.RequireToken(), handling.Wrap("OAuth 应用密钥重置失败", rotateSecretHandler))
	group.DELETE("/:appID/secret", middleware.RequireToken(), handling.Wrap("OAuth 应用密钥删除失败", deleteSecretHandler))
	group.PUT("/:appID/icon", middleware.RequireToken(), middleware.LimitSize(5<<20), handling.Wrap("OAuth 应用图标设置失败", setIconHandler))
	group.DELETE("/:appID/icon", middleware.RequireToken(), handling.Wrap("OAuth 应用图标删除失败", deleteIconHandler))

	// 统计定义：配置资源，复用应用管理的权限与所有者校验。
	group.GET("/:appID/stats", middleware.RequireToken(), handling.Wrap("统计定义获取失败", listStatDefinitionsHandler))
	group.POST("/:appID/stats", middleware.RequireToken(), handling.Wrap("统计定义创建失败", createStatDefinitionHandler))
	group.PUT("/:appID/stats/order", middleware.RequireToken(), handling.Wrap("统计定义排序失败", reorderStatDefinitionsHandler))
	group.PATCH("/:appID/stats/:statID", middleware.RequireToken(), handling.Wrap("统计定义修改失败", updateStatDefinitionHandler))
	group.DELETE("/:appID/stats/:statID", middleware.RequireToken(), handling.Wrap("统计定义删除失败", deleteStatDefinitionHandler))

	// 用户授权管理：查看/撤销自己授予应用的权限；oauths.* 可管理他人。
	// internal 组已拒绝 OAuth 令牌，stepup 令牌由处理器内的权限检查拒绝。
	group.GET("/authorizations", middleware.RequireToken(), handling.Wrap("授权列表获取失败", listAuthorizationsHandler))
	group.GET("/authorizations/:id", middleware.RequireToken(), handling.Wrap("授权列表获取失败", listAuthorizationsHandler))
	group.DELETE("/authorizations/:authID", middleware.RequireToken(), handling.Wrap("授权撤销失败", revokeAuthorizationHandler))

	// 图标需要出现在 OAuth 授权页等公开页面，走无需令牌的对外接口。
	api.GET("/app/:appID/icon", handling.Wrap("OAuth 应用图标获取失败", getIconHandler))
}
