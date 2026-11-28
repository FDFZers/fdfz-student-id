package presence

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	presencesvc "fdfz-student-id/internal/service/presence"
	usersvc "fdfz-student-id/internal/service/user"
)

const maxQueryUsers = 100

type queryRequest struct {
	UserIDs []int64 `json:"user_ids"`
}

func queryHandler(c *gin.Context) *errs.Error {
	var req queryRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		return err
	}
	if len(req.UserIDs) == 0 {
		return errs.BadRequestError().AppendDetails("user_ids 不能为空")
	}
	if len(req.UserIDs) > maxQueryUsers {
		return errs.BadRequestError().AppendDetails("一次最多查询 100 个用户")
	}

	claims := httpx.MustGetClaims(c)
	c.Request = c.Request.WithContext(usersvc.WithFollowRelationshipCache(c.Request.Context()))
	targets, err := usersvc.GetUsersByIDs(c.Request.Context(), req.UserIDs)
	if err != nil {
		return err
	}

	allowed := make([]int64, 0, len(req.UserIDs))
	seen := make(map[int64]struct{}, len(req.UserIDs))
	for _, id := range req.UserIDs {
		if id <= 0 {
			return errs.BadRequestError().AppendDetails("用户 ID 格式错误")
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		target := targets[id]
		if target == nil {
			continue
		}
		visible, err := presencesvc.CanView(c.Request.Context(), claims, target)
		if err != nil {
			return err
		}
		if visible {
			allowed = append(allowed, id)
		}
	}

	views, err := presencesvc.GetMany(c.Request.Context(), allowed)
	if err != nil {
		return err
	}
	loginStreaks, err := presencesvc.GetLoginStreaks(c.Request.Context(), allowed)
	if err != nil {
		return err
	}

	users := make([]*presenceWithLoginStreak, 0, len(allowed))
	for _, id := range allowed {
		users = append(users, &presenceWithLoginStreak{
			UserID:      id,
			View:        views[id],
			LoginStreak: loginStreaks[id],
		})
	}
	c.JSON(http.StatusOK, gin.H{
		"users":                      users,
		"online_threshold_seconds":   presencesvc.OnlineThresholdSeconds,
		"heartbeat_interval_seconds": presencesvc.HeartbeatIntervalSeconds,
		"server_time":                time.Now().UTC(),
	})
	return nil
}
