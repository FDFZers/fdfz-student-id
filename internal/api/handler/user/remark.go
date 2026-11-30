package user

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	usersvc "fdfz-student-id/internal/service/user"
	"fdfz-student-id/internal/validation"
)

// remarkOwnerTarget 解析备注接口的所有者与目标用户：所有者缺省为当前用户，管理员接口由 :userID 指定。
// 自己给自己设置备注没有意义，统一拒绝。
func remarkOwnerTarget(c *gin.Context) (int64, int64, *errs.Error) {
	claims := httpx.MustGetClaims(c)
	ownerID, err := httpx.ParseUserID(c, claims.UserID)
	if err != nil {
		return 0, 0, err
	}
	targetID, err := httpx.ParseID(c, "targetUserID", "用户")
	if err != nil {
		return 0, 0, err
	}
	if ownerID == targetID {
		return 0, 0, errs.BadRequestError().AppendDetails("不能给自己设置备注")
	}
	return ownerID, targetID, nil
}

// listRemarksHandler 列出备注：普通接口返回自己的备注，管理员接口返回指定用户的备注。
func listRemarksHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)
	ownerID, err := httpx.ParseUserID(c, claims.UserID)
	if err != nil {
		return err
	}

	remarks, err := usersvc.ListRemarks(c.Request.Context(), ownerID)
	if err != nil {
		return err
	}
	httpx.RespondList(c, len(remarks), remarks)
	return nil
}

// getRemarkHandler 返回所有者对目标用户的备注；未设置时 remark 为 null。
func getRemarkHandler(c *gin.Context) *errs.Error {
	ownerID, targetID, err := remarkOwnerTarget(c)
	if err != nil {
		return err
	}

	remark, err := usersvc.GetRemark(c.Request.Context(), ownerID, targetID)
	if err != nil {
		return err
	}

	view := gin.H{"target_user_id": targetID, "remark": nil}
	if remark != nil {
		view["remark"] = remark.Remark
		view["created_at"] = remark.CreatedAt
		view["updated_at"] = remark.UpdatedAt
	}
	c.JSON(http.StatusOK, view)
	return nil
}

// setRemarkRequest 是设置备注名称的请求体。
type setRemarkRequest struct {
	Remark string `json:"remark"`
}

// setRemarkHandler 设置或更新备注名称；管理员接口可修改任意用户的备注。
func setRemarkHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)
	ownerID, targetID, err := remarkOwnerTarget(c)
	if err != nil {
		return err
	}

	var req setRemarkRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		return err
	}
	remark := strings.TrimSpace(req.Remark)
	if err := validation.ValidateUserRemark(remark); err != nil {
		return err
	}
	if err := httpx.EnsureUserExists(c, ownerID); err != nil {
		return err
	}
	if err := httpx.EnsureUserExists(c, targetID); err != nil {
		return err
	}

	result, err := usersvc.SetRemark(c.Request.Context(), ownerID, targetID, remark)
	if err != nil {
		return err
	}

	if ownerID != claims.UserID {
		slog.Info("User remark set by admin",
			"owner_id", ownerID, "target_id", targetID, "operator_id", claims.UserID)
	}
	c.JSON(http.StatusOK, result)
	return nil
}

// deleteRemarkHandler 删除备注；未设置时同样返回成功（幂等）。
func deleteRemarkHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)
	ownerID, targetID, err := remarkOwnerTarget(c)
	if err != nil {
		return err
	}

	if err := usersvc.DeleteRemark(c.Request.Context(), ownerID, targetID); err != nil {
		return err
	}
	if ownerID != claims.UserID {
		slog.Info("User remark deleted by admin",
			"owner_id", ownerID, "target_id", targetID, "operator_id", claims.UserID)
	}
	httpx.RespondOK(c)
	return nil
}
