package experience

import (
	permsvc "fdfz-student-id/internal/service/perm"
	"net/http"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	experiencesvc "fdfz-student-id/internal/service/experience"
	searchsvc "fdfz-student-id/internal/service/search"
)

// logsHandler 分页返回目标用户的经验变动记录；未带 userID 时读取当前用户。
// 自己读取需 user.experience.log.read，管理员读取他人需 users.experience.log.read。
func logsHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)
	targetID, err := httpx.ParseUserID(c, claims.UserID)
	if err != nil {
		return err
	}

	var allowed bool
	if claims.UserID == targetID {
		allowed = permsvc.HasPermission(claims, permsvc.PermUserExperienceLogRead)
	} else {
		allowed = permsvc.HasPermission(claims, permsvc.PermUsersExperienceLogRead)
	}
	if !allowed {
		return errs.PermissionDeniedError().AppendDetails("权限不足").Seal()
	}

	limit, offset := searchsvc.ParseQueryPagination(c)
	logs, count, err := experiencesvc.ListLogs(c.Request.Context(), targetID, limit, offset)
	if err != nil {
		return err
	}

	// 操作管理员 ID 仅向拥有「读取他人经验记录」权限的管理员返回；
	// 普通用户读取自己的记录时不下发，避免暴露管理员的用户 ID。
	if !permsvc.HasPermission(claims, permsvc.PermUsersExperienceLogRead) {
		for _, entry := range logs {
			entry.OperatorUserID = nil
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"count": count,
		"logs":  logs,
	})
	return nil
}
