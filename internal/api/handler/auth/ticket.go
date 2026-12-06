package auth

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	"fdfz-student-id/internal/platform/cfg"
	"fdfz-student-id/internal/platform/crypto"
	usersvc "fdfz-student-id/internal/service/user"
)

// issueTicketHandler 用当前 user 令牌换签 1 小时的工单令牌，并写入非 HttpOnly Cookie。
// 封禁用户仍可换签，令牌 banned claim 由当前封禁状态决定。
func issueTicketHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)

	usr, err := usersvc.GetUserByID(c.Request.Context(), claims.UserID)
	if err != nil {
		return err
	} else if usr == nil {
		return errs.NotFoundError().AppendDetails("用户不存在")
	}

	ban, err := usersvc.GetUserBan(c.Request.Context(), claims.UserID)
	if err != nil {
		return err
	}

	ticketToken, e := crypto.GenerateJWT(uuid.New(), &model.TokenClaims{
		UserID:    usr.ID,
		TokenType: model.TokenTypeTicket,
		Banned:    ban != nil,
	}, cfg.C.TicketTokenTTL)
	if e != nil {
		return errs.CreateAndLogInternalError(e, "Failed to generate ticket token").AppendDetails("工单令牌生成失败")
	}

	httpx.SetTicketCookie(c, ticketToken, int(cfg.C.TicketTokenTTL.Seconds()))
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{
		"expires_in": int(cfg.C.TicketTokenTTL.Seconds()),
		"banned":     ban != nil,
	})
	return nil
}
