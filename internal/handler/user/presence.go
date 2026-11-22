package user

import (
	"log/slog"

	"fdfz-student-id/internal/model"
	presencesvc "fdfz-student-id/internal/service/presence"

	"github.com/gin-gonic/gin"
)

// attachPresence 为已通过 UsersJSON 过滤的用户资料补充在线状态。
// 只有包含 username、未注销、且通过 presence 可见性检查的用户才会读取在线状态；
// Redis/数据库异常时静默省略，避免影响资料接口。
func attachPresence(
	c *gin.Context,
	claims *model.RegisteredTokenClaims,
	items []gin.H,
	targets []*model.User,
) {
	targetByID := make(map[int64]*model.User, len(targets))
	for _, target := range targets {
		if target != nil {
			targetByID[target.ID] = target
		}
	}

	allowed := make(map[int64]struct{}, len(items))
	ids := make([]int64, 0, len(items))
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
		target := targetByID[id]
		if target == nil {
			continue
		}
		visible, err := presencesvc.CanView(c.Request.Context(), claims, target)
		if err != nil {
			slog.Warn("Failed to check presence visibility", "user_id", id, "error", err.Info)
			continue
		}
		if !visible {
			continue
		}
		allowed[id] = struct{}{}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return
	}

	views, err := presencesvc.GetMany(c.Request.Context(), ids)
	if err != nil {
		slog.Warn("Failed to attach presence to user response", "error", err.Info)
		return
	}
	for _, item := range items {
		id, ok := item["id"].(int64)
		if !ok {
			continue
		}
		if _, ok := allowed[id]; !ok {
			continue
		}
		if view, exists := views[id]; exists {
			item["presence"] = view
		}
	}
}
