package app

import (
	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/api/middleware"
	permsvc "fdfz-student-id/internal/service/perm"
)

// InitRoutes 注册 OAuth 应用管理路由。
func InitRoutes(api, internal *gin.RouterGroup) {
	group := internal.Group("/app")

	// 创建应用、停用/启用仅管理员可用；删除允许全局删除权限或应用所有者删除自己的应用。
	group.POST("", middleware.RequirePermission(permsvc.PermAppsCreate), httpx.Wrap("OAuth 应用创建失败", createAppHandler))
	group.POST("/:appID/suspend", middleware.RequirePermission(permsvc.PermAppsSuspend), httpx.Wrap("OAuth 应用停用失败", suspendAppHandler))
	group.POST("/:appID/activate", middleware.RequirePermission(permsvc.PermAppsSuspend), httpx.Wrap("OAuth 应用启用失败", activateAppHandler))
	group.DELETE("/:appID", middleware.RequireToken(), httpx.Wrap("OAuth 应用删除失败", deleteAppHandler))

	// 搜索、详情、修改、密钥与图标：管理员可操作全部应用，应用所有者可操作自己的应用。
	group.GET("/search/info", middleware.RequireToken(), httpx.Wrap("应用搜索信息获取失败", appSearchInfoHandler))
	group.POST("/search/query", middleware.RequireToken(), httpx.Wrap("应用搜索失败", appSearchQueryHandler))
	group.GET("/:appID", middleware.RequireToken(), httpx.Wrap("OAuth 应用获取失败", getAppHandler))
	group.PATCH("/:appID", middleware.RequireToken(), httpx.Wrap("OAuth 应用修改失败", updateAppHandler))
	group.POST("/:appID/secret/rotate", middleware.RequireToken(), httpx.Wrap("OAuth 应用密钥重置失败", rotateSecretHandler))
	group.DELETE("/:appID/secret", middleware.RequireToken(), httpx.Wrap("OAuth 应用密钥删除失败", deleteSecretHandler))
	group.PUT("/:appID/icon", middleware.RequireToken(), middleware.LimitSize(maxAppIconBytes), httpx.Wrap("OAuth 应用图标设置失败", setIconHandler))
	group.DELETE("/:appID/icon", middleware.RequireToken(), httpx.Wrap("OAuth 应用图标删除失败", deleteIconHandler))

	// 统计定义：配置资源，复用应用管理的权限与所有者校验。
	group.GET("/:appID/stats", middleware.RequireToken(), httpx.Wrap("统计定义获取失败", listStatDefinitionsHandler))
	group.POST("/:appID/stats", middleware.RequireToken(), httpx.Wrap("统计定义创建失败", createStatDefinitionHandler))
	group.PUT("/:appID/stats/order", middleware.RequireToken(), httpx.Wrap("统计定义排序失败", reorderStatDefinitionsHandler))
	group.PATCH("/:appID/stats/:statID", middleware.RequireToken(), httpx.Wrap("统计定义修改失败", updateStatDefinitionHandler))
	group.DELETE("/:appID/stats/:statID", middleware.RequireToken(), httpx.Wrap("统计定义删除失败", deleteStatDefinitionHandler))

	// 用户授权管理：查看/撤销自己授予应用的权限；oauths.* 可管理他人。
	// internal 组已拒绝 OAuth 令牌，stepup 令牌由处理器内的权限检查拒绝。
	group.GET("/authorizations", middleware.RequireToken(), httpx.Wrap("授权列表获取失败", listAuthorizationsHandler))
	group.GET("/authorizations/:userID", middleware.RequireToken(), httpx.Wrap("授权列表获取失败", listAuthorizationsHandler))
	group.DELETE("/authorizations/:authID", middleware.RequireToken(), httpx.Wrap("授权撤销失败", revokeAuthorizationHandler))

	// 图标需要出现在 OAuth 授权页等公开页面，走无需令牌的对外接口。
	api.GET("/app/:appID/icon", httpx.Wrap("OAuth 应用图标获取失败", getIconHandler))

	// 应用启动时用客户端密钥全量同步自己的权限定义（一次请求完成新增/更新/删除）。
	api.PUT("/app/permissions", httpx.Wrap("应用权限同步失败", syncAppPermissionsHandler))
	api.PUT("/app/permissions/grants", httpx.Wrap("应用权限授权失败", grantAppPermissionsHandler))
}
