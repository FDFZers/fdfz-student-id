package user

import (
	"net/http"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	usersvc "fdfz-student-id/internal/service/user"
	"fdfz-student-id/internal/util/handling"

	"github.com/gin-gonic/gin"
)

// respondUserProfile 统一输出用户资料，并补齐在线状态与置顶统计。
// 所有关联可见性共用同一个请求级关注关系缓存。
func respondUserProfile(
	c *gin.Context,
	claims *model.RegisteredTokenClaims,
	target *model.User,
) *errs.Error {
	c.Request = c.Request.WithContext(usersvc.WithFollowRelationshipCache(c.Request.Context()))

	filtered, err := handling.UsersJSON(c.Request.Context(), claims, target)
	if err != nil {
		return err
	}
	attachPresence(c, claims, filtered, []*model.User{target})
	attachPinnedStats(c, claims, filtered)

	c.JSON(http.StatusOK, filtered[0])
	return nil
}
