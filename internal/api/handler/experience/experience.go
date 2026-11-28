package experience

import (
	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/api/middleware"
	permsvc "fdfz-student-id/internal/service/perm"
)

// InitRoutes 注册等级与经验接口；应用增加经验通过 Authorization Basic 使用客户端密钥认证。
func InitRoutes(api *gin.RouterGroup) {
	g := api.Group("/experience")

	g.GET("/levels", httpx.Wrap("等级信息获取失败", levelsHandler))
	g.GET("/logs", middleware.RequirePermission(permsvc.PermUserExperienceLogRead), httpx.Wrap("经验变动记录获取失败", logsHandler))
	g.GET("", middleware.RequireToken(), httpx.Wrap("经验信息获取失败", getHandler))
	g.GET("/:userID", middleware.RequireToken(), httpx.Wrap("经验信息获取失败", getHandler))
	g.POST("/:userID", middleware.LimitSize(64<<10), httpx.Wrap("经验增加失败", grantHandler))
}
