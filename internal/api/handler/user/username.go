package user

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	usersvc "fdfz-student-id/internal/service/user"
)

// getUsernameHistoryHandler 返回目标用户曾使用过的用户名；未带 id 时读取当前用户。
// 读取自己需 user.username.read.history，读取他人需 users.username.read.history。
func getUsernameHistoryHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)
	targetID, err := httpx.ParseUserID(c, claims.UserID, "id")
	if err != nil {
		return err
	}

	usr, err := usersvc.GetUserByID(c.Request.Context(), targetID)
	if err != nil {
		return err
	} else if usr == nil {
		return errs.NotFoundError().AppendDetails("用户不存在")
	}

	history, err := usersvc.ListPreviousUsernames(c.Request.Context(), targetID, usr.Username)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, gin.H{
		"user_id":          targetID,
		"current_username": usr.Username,
		"count":            len(history),
		"data":             history,
	})
	return nil
}
