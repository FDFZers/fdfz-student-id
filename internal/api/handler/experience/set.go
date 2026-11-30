package experience

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	experiencesvc "fdfz-student-id/internal/service/experience"
	notificationsvc "fdfz-student-id/internal/service/notifications"
	"fdfz-student-id/internal/validation"
)

// setExperienceRequest 是管理员设置用户经验的请求体。
type setExperienceRequest struct {
	Experience *int64 `json:"experience"` // 目标总经验，必填且为非负整数
	Reason     string `json:"reason"`     // 变动原因，写入经验变动记录
}

// setExperienceHandler 管理员把指定用户的总经验设置为 experience。
// 需要 users.experience.write 权限；实际变动量写入经验变动记录并发送即时通知，
// 经验未变化时不写记录、不发送通知。
func setExperienceHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)

	targetID, err := httpx.ParseID(c, "userID", "用户")
	if err != nil {
		return err
	}

	var req setExperienceRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		return err
	}
	if req.Experience == nil {
		return errs.BadRequestError().AppendDetails("未提供经验值")
	}
	if *req.Experience < 0 {
		return errs.BadRequestError().AppendDetails("经验值不能为负数")
	}
	reason := strings.Join(strings.Fields(req.Reason), " ")
	if err := validation.ValidateExperienceReason(reason); err != nil {
		return err
	}

	result, err := experiencesvc.SetByAdmin(c.Request.Context(), claims.UserID, targetID, *req.Experience, reason)
	if err != nil {
		return err
	}

	if result.Delta != 0 {
		notificationsvc.ToUserInstant(c.Request.Context(), targetID,
			notificationsvc.NewExperienceChangedMessage(result.Delta, reason))
	}

	slog.Info("User experience set by admin",
		"user_id", targetID,
		"operator_id", claims.UserID,
		"experience", result.Experience,
		"delta", result.Delta,
	)

	c.JSON(http.StatusOK, result)
	return nil
}
