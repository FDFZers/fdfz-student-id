package experience

import (
	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/api/middleware"
	permsvc "fdfz-student-id/internal/service/perm"
)

// InitRoutes 注册等级与经验接口；应用增加经验通过 Authorization Basic 使用客户端密钥认证。
// 自己的等级/经验在 api；经验变动记录、指定其他用户的经验读取与管理员设置经验在 internal。
func InitRoutes(api, internal *gin.RouterGroup) {
	a := api.Group("/experience")
	i := internal.Group("/experience")

	a.GET("/levels", httpx.Wrap("等级信息获取失败", levelsHandler))
	a.GET("/info", middleware.RequireToken(), httpx.Wrap("经验信息获取失败", getHandler))
	a.POST("/grant/:userID", middleware.LimitSize(64<<10), httpx.Wrap("经验增加失败", grantHandler))

	i.GET("/logs", middleware.RequirePermission(permsvc.PermUserExperienceLogRead), httpx.Wrap("经验变动记录获取失败", logsHandler))
	i.GET("/logs/:userID", middleware.RequirePermission(permsvc.PermUserExperienceLogRead), httpx.Wrap("经验变动记录获取失败", logsHandler))
	i.GET("/info/:userID", middleware.RequireToken(), httpx.Wrap("经验信息获取失败", getHandler))
	i.PUT("/:userID", middleware.RequirePermission(permsvc.PermUsersExperienceWrite), httpx.Wrap("用户经验修改失败", setExperienceHandler))
}
