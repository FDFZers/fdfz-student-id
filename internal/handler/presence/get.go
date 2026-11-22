package presence

import (
	"net/http"
	"time"

	"fdfz-student-id/internal/errs"
	presencesvc "fdfz-student-id/internal/service/presence"
	usersvc "fdfz-student-id/internal/service/user"
	"fdfz-student-id/internal/util/handling"

	"github.com/gin-gonic/gin"
)

func getHandler(c *gin.Context) *errs.Error {
	claims := handling.MustGetClaims(c)
	c.Request = c.Request.WithContext(usersvc.WithFollowRelationshipCache(c.Request.Context()))
	targetID, err := handling.ParseID(c, "userID", "用户")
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
	c.JSON(http.StatusOK, gin.H{
		"presence":                   view,
		"online_threshold_seconds":   presencesvc.OnlineThresholdSeconds,
		"heartbeat_interval_seconds": presencesvc.HeartbeatIntervalSeconds,
		"server_time":                time.Now().UTC(),
	})
	return nil
}
