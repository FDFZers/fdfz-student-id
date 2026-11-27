package security

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/authz"
	"fdfz-student-id/internal/errs"
	notificationsvc "fdfz-student-id/internal/service/notifications"
	usersvc "fdfz-student-id/internal/service/user"
	"fdfz-student-id/internal/validation"
)

// usernameChangeJSON 输出当前用户名与最近 365 天内的改名配额。
func usernameChangeJSON(username string, quota usersvc.UsernameChangeQuota) gin.H {
	return gin.H{
		"username":          username,
		"limit":             usersvc.UsernameChangeLimit,
		"used":              quota.Used,
		"remaining":         quota.Remaining,
		"window_days":       int(usersvc.UsernameChangeWindow / (24 * time.Hour)),
		"last_changed_at":   quota.LastChangedAt,
		"next_available_at": quota.NextAvailableAt,
	}
}

// getUsernameChangeStatusHandler 返回当前用户名与剩余改名次数，供前端在提交前提示配额。
func getUsernameChangeStatusHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)
	ctx := c.Request.Context()

	usr, err := usersvc.GetUserByID(ctx, claims.UserID)
	if err != nil {
		return err
	} else if usr == nil {
		return errs.NotFoundError().AppendDetails("用户不存在")
	}

	quota, err := usersvc.GetUsernameChangeQuota(ctx, claims.UserID)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, usernameChangeJSON(usr.Username, quota))
	return nil
}

// changeUsernameReq 是用户名修改请求体。
type changeUsernameReq struct {
	Username string `json:"username"`
}

// changeUsernameHandler 修改当前用户自己的用户名，并在成功后发送安全通知。
// 只需提权令牌；任意 365 天内最多 2 次，保留名称仅对有管理写权限的用户开放。
func changeUsernameHandler(c *gin.Context) *errs.Error {
	var req changeUsernameReq
	if err := httpx.BindJSON(c, &req); err != nil {
		return err
	}
	if err := validation.ValidateNewUsername(req.Username); err != nil {
		return err
	}

	claims := httpx.MustGetClaims(c)
	ctx := c.Request.Context()

	ban, err := usersvc.GetUserBan(ctx, claims.UserID)
	if err != nil {
		return err
	}
	if ban != nil {
		return httpx.BannedError(ban)
	}

	// 普通用户不能占用系统保留名称；有管理写权限的用户走数据库判定，令牌本身不含权限。
	var allowReserved bool
	if validation.IsReservedUsername(req.Username) {
		allowReserved, err = authz.UserHasWritePerm(ctx, claims.UserID)
		if err != nil {
			return err
		}
	}

	result, err := usersvc.ChangeUsername(ctx, claims.UserID, req.Username, allowReserved)
	if err != nil {
		return err
	}

	notificationsvc.ToUser(ctx, claims.UserID,
		notificationsvc.NewUsernameChangedMessage(result.OldUsername, result.Username, result.Quota.Remaining))

	slog.Info("Username changed",
		"user_id", claims.UserID,
		"old_username", result.OldUsername,
		"new_username", result.Username,
	)

	c.JSON(http.StatusOK, usernameChangeJSON(result.Username, result.Quota))
	return nil
}
