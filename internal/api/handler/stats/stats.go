package stats

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/api/middleware"
	"fdfz-student-id/internal/errs"
	permsvc "fdfz-student-id/internal/service/perm"
	statsvc "fdfz-student-id/internal/service/stats"
)

// InitRoutes 注册统计数据路由：api 只包含 requestable 的个人读取与应用写入，其余放 internal。
func InitRoutes(api, internal *gin.RouterGroup) {
	a := api.Group("/stats")
	i := internal.Group("/stats")

	// 自己的统计读取（user.stats.read 可申请）
	a.GET("/info", middleware.RequirePermission(permsvc.PermUserStatsRead), httpx.Wrap("统计数据获取失败", infoHandler))
	a.GET("/info/sidebar", middleware.RequirePermission(permsvc.PermUserStatsRead), httpx.Wrap("置顶统计获取失败", sidebarHandler))

	// 应用密钥写入不依赖用户权限，保留在 api。
	a.POST("/values/:userID", middleware.LimitSize(64<<10), httpx.Wrap("统计值写入失败", writeValuesHandler))
	a.DELETE("/values/:userID", middleware.LimitSize(64<<10), httpx.Wrap("统计值清除失败", clearValuesHandler))

	// 指定其他用户、管理侧列表与非 requestable 的个人写操作放 internal。
	i.GET("/info/:userID", middleware.RequireToken(), httpx.Wrap("统计数据获取失败", userInfoHandler))
	i.GET("/info/:userID/sidebar", middleware.RequireToken(), httpx.Wrap("置顶统计获取失败", userSidebarHandler))

	i.PUT("/pin", middleware.RequirePermission(permsvc.PermUserStatsWrite), httpx.Wrap("置顶设置失败", setPinsHandler))
	i.POST("/pins/:definitionID", middleware.RequirePermission(permsvc.PermUserStatsWrite), httpx.Wrap("置顶设置失败", pinHandler))
	i.PUT("/pins/:definitionID", middleware.RequirePermission(permsvc.PermUserStatsWrite), httpx.Wrap("置顶排序失败", movePinHandler))
	i.DELETE("/pins/:definitionID", middleware.RequirePermission(permsvc.PermUserStatsWrite), httpx.Wrap("取消置顶失败", unpinHandler))

	i.PATCH("/visibility/:definitionID", middleware.RequirePermission(permsvc.PermUserStatsWrite), httpx.Wrap("统计可见性设置失败", setVisibilityHandler))
	i.DELETE("/visibility/:definitionID", middleware.RequirePermission(permsvc.PermUserStatsWrite), httpx.Wrap("统计可见性重置失败", resetVisibilityHandler))
	i.GET("/visibilities/:userID/:definitionID", middleware.RequireToken(), httpx.Wrap("统计可见性获取失败", getVisibilityHandler))

	i.GET("/values", middleware.RequireToken(), httpx.Wrap("统计值获取失败", listValuesHandler))
	i.GET("/values/:userID", middleware.RequireToken(), httpx.Wrap("统计值获取失败", userValuesHandler))
}

// respondPins 返回用户当前的置顶列表，供所有置顶相关接口复用。
func respondPins(c *gin.Context, userID int64, stats []*statsvc.UserStat) {
	c.JSON(http.StatusOK, gin.H{
		"user_id": userID,
		"limit":   statsvc.PinLimit,
		"count":   len(stats),
		"stats":   stats,
	})
}

// parseOptionalQueryID 解析可选的 query 参数 ID；空串返回 nil，非法值返回 400。
func parseOptionalQueryID(c *gin.Context, name, item string) (*int64, *errs.Error) {
	raw := strings.TrimSpace(c.Query(name))
	if raw == "" {
		return nil, nil
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return nil, errs.BadRequestError().AppendDetails(item + " ID 格式错误")
	}
	return &id, nil
}
