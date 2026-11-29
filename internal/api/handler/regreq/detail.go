package regreq

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/dto"
	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	filestoresvc "fdfz-student-id/internal/service/filestore"
	permsvc "fdfz-student-id/internal/service/perm"
	usersvc "fdfz-student-id/internal/service/user"
	"fdfz-student-id/internal/validation"
)

// getRegisterRequestHandler 查询单条注册申请详情，需要 register_requests.read 权限。
// 注意：响应包含表单中的身份信息与审核信息，但不返回密码哈希。
func getRegisterRequestHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)
	if !permsvc.HasPermission(claims, permsvc.PermRegisterRequestRead) {
		return errs.PermissionDeniedError().AppendDetails("权限不足").Seal()
	}

	id, err := validation.ParseUUID(c.Param("requestID"), "注册请求 ID")
	if err != nil {
		return err
	}

	request, err := usersvc.GetRegisterRequestByID(c.Request.Context(), id)
	if err != nil {
		return err
	} else if request == nil {
		return errs.NotFoundError().AppendDetails("注册请求不存在")
	}

	c.JSON(http.StatusOK, dto.RegisterRequestJSON(request))
	return nil
}

// getRegisterRequestProofImageHandler 获取注册申请的佐证图片：校验权限后 302 重定向到 filestore 地址。
// 注意：只校验注册申请存在，不校验图片是否已上传成功，文件缺失时由 filestore 返回 404。
func getRegisterRequestProofImageHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)
	if !permsvc.HasPermission(claims, permsvc.PermRegisterRequestRead) {
		return errs.PermissionDeniedError().AppendDetails("权限不足").Seal()
	}

	id, err := validation.ParseUUID(c.Param("requestID"), "注册请求 ID")
	if err != nil {
		return err
	}

	request, err := usersvc.GetRegisterRequestByID(c.Request.Context(), id)
	if err != nil {
		return err
	} else if request == nil {
		return errs.NotFoundError().AppendDetails("注册请求不存在")
	}

	fileURL, err := filestoresvc.BuildFileURL("/student_id/proof_images/" + request.ID.String())
	if err != nil {
		return err
	}

	c.Redirect(http.StatusFound, fileURL)
	return nil
}
