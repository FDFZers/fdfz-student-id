package regreq

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/dto"
	"fdfz-student-id/internal/errs"
	captchasvc "fdfz-student-id/internal/service/captcha"
	usersvc "fdfz-student-id/internal/service/user"
	"fdfz-student-id/internal/validation"
)

// registerRequestStatusHandler 查询注册申请的审核状态，无需登录。
// 凭申请 ID + Altcha 人机验证即可查询，只返回状态、审核意见与审核时间，不泄露表单内容。
func registerRequestStatusHandler(c *gin.Context) *errs.Error {
	if err := captchasvc.VerifyPayloadStr(c.Request.Context(), c.Query("altcha_payload")); err != nil {
		return err
	}

	id, err := validation.ParseUUID(c.Query("id"), "注册请求 ID")
	if err != nil {
		return err
	}

	req, err := usersvc.GetRegisterRequestByID(c.Request.Context(), id)
	if err != nil {
		return err
	}
	if req == nil {
		return errs.NotFoundError().AppendDetails("注册请求不存在")
	}

	c.JSON(http.StatusOK, dto.RegisterRequestStatusJSON(req))
	return nil
}
