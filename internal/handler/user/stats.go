package user

import (
	"log/slog"

	"fdfz-student-id/internal/model"
	statsvc "fdfz-student-id/internal/service/stats"

	"github.com/gin-gonic/gin"
)

// profilePinnedStat 是用户资料中置顶统计项的精简表示。
// 用户资料只暴露名称、值、置顶位置和来源应用标识，不返回定义、可见性等管理字段。
type profilePinnedStat struct {
	Name        string         `json:"name"`
	Value       float64        `json:"value"`
	PinPosition int16          `json:"pin_position"`
	App         profileStatApp `json:"app"`
}

type profileStatApp struct {
	ID        int64  `json:"id"`
	Namespace string `json:"namespace"`
}

// toProfilePinnedStats 把完整统计对象裁剪为用户资料需要的字段。
func toProfilePinnedStats(stats []*statsvc.UserStat) []profilePinnedStat {
	result := make([]profilePinnedStat, 0, len(stats))
	for _, stat := range stats {
		if stat == nil {
			continue
		}
		position := int16(0)
		if stat.PinPosition != nil {
			position = *stat.PinPosition
		}
		result = append(result, profilePinnedStat{
			Name:        stat.Name,
			Value:       stat.Value,
			PinPosition: position,
			App: profileStatApp{
				ID:        stat.App.ID,
				Namespace: stat.App.Namespace,
			},
		})
	}
	return result
}

// attachPinnedStats 为用户资料补充调用者可见的置顶统计项。
// 没有统计读取权限或查询失败时省略字段，不影响基础资料接口。
func attachPinnedStats(c *gin.Context, claims *model.RegisteredTokenClaims, items []gin.H) {
	for _, item := range items {
		if _, ok := item["username"]; !ok {
			continue
		}
		if deleted, _ := item["deleted"].(bool); deleted {
			continue
		}
		id, ok := item["id"].(int64)
		if !ok || id <= 0 {
			continue
		}
		stats, err := statsvc.ListPinnedProfileStats(c.Request.Context(), claims, id)
		if err != nil {
			slog.Warn("Failed to attach pinned stats to user response", "user_id", id, "error", err.Info)
			continue
		}
		item["stats"] = toProfilePinnedStats(stats)
	}
}
