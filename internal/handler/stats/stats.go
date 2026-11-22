package stats

import (
	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/middleware"
	permsvc "fdfz-student-id/internal/service/perm"
	statsvc "fdfz-student-id/internal/service/stats"
	"fdfz-student-id/internal/util/handling"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

// InitRoutes 注册统计数据用户侧与应用写入路由。
func InitRoutes(api *gin.RouterGroup) {
	s := api.Group("/stats")

	// 静态路径先注册，避免被 /info/:id 或 /values/:userID 抢占。
	s.GET("/info", middleware.RequirePermission(permsvc.PermUserStatsRead), handling.Wrap("统计数据获取失败", infoHandler))
	s.GET("/info/sidebar", middleware.RequirePermission(permsvc.PermUserStatsRead), handling.Wrap("置顶统计获取失败", sidebarHandler))
	s.GET("/info/:id", middleware.RequireToken(), handling.Wrap("统计数据获取失败", userInfoHandler))
	s.GET("/info/:id/sidebar", middleware.RequireToken(), handling.Wrap("置顶统计获取失败", userSidebarHandler))

	s.PUT("/pin", middleware.RequirePermission(permsvc.PermUserStatsWrite), handling.Wrap("置顶设置失败", setPinsHandler))
	s.POST("/pins/:id", middleware.RequirePermission(permsvc.PermUserStatsWrite), handling.Wrap("置顶设置失败", pinHandler))
	s.PUT("/pins/:id", middleware.RequirePermission(permsvc.PermUserStatsWrite), handling.Wrap("置顶排序失败", movePinHandler))
	s.DELETE("/pins/:id", middleware.RequirePermission(permsvc.PermUserStatsWrite), handling.Wrap("取消置顶失败", unpinHandler))

	s.PATCH("/visibility/:definitionID", middleware.RequirePermission(permsvc.PermUserStatsWrite), handling.Wrap("统计可见性设置失败", setVisibilityHandler))
	s.DELETE("/visibility/:definitionID", middleware.RequirePermission(permsvc.PermUserStatsWrite), handling.Wrap("统计可见性重置失败", resetVisibilityHandler))
	s.GET("/visibilities/:userID/:definitionID", middleware.RequireToken(), handling.Wrap("统计可见性获取失败", getVisibilityHandler))

	s.GET("/values", middleware.RequireToken(), handling.Wrap("统计值获取失败", listValuesHandler))
	s.GET("/values/:userID", middleware.RequireToken(), handling.Wrap("统计值获取失败", userValuesHandler))
	s.POST("/values/:userID", middleware.LimitSize(64<<10), handling.Wrap("统计值写入失败", writeValuesHandler))
	s.DELETE("/values/:userID", middleware.LimitSize(64<<10), handling.Wrap("统计值清除失败", clearValuesHandler))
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
