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

func getHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)
	c.Request = c.Request.WithContext(usersvc.WithFollowRelationshipCache(c.Request.Context()))
	targetID, err := httpx.ParseUserID(c, claims.UserID)
	if err != nil {
		return err
	}
	target, err := usersvc.GetUserByID(c.Request.Context(), targetID)
	if err != nil {
		return err
	}
	if target == nil {
		return errs.NotFoundError().AppendDetails("用户不存在")
	}
	visible, err := presencesvc.CanView(c.Request.Context(), claims, target)
	if err != nil {
		return err
	}
	if !visible {
		return errs.PermissionDeniedError().AppendDetails("权限不足").Seal()
	}

	view, err := presencesvc.Get(c.Request.Context(), targetID)
	if err != nil {
		return err
	}
	loginStreak, err := presencesvc.GetLoginStreak(c.Request.Context(), targetID)
	if err != nil {
		return err
	}
	c.JSON(http.StatusOK, gin.H{
		"presence": &presenceWithLoginStreak{
			View:        view,
			LoginStreak: loginStreak,
		},
		"online_threshold_seconds":   presencesvc.OnlineThresholdSeconds,
		"heartbeat_interval_seconds": presencesvc.HeartbeatIntervalSeconds,
		"server_time":                time.Now().UTC(),
	})
	return nil
}
