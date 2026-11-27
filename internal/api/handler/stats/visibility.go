package stats

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	statsvc "fdfz-student-id/internal/service/stats"
	"fdfz-student-id/internal/validation"
)

type setVisibilityRequest struct {
	Visibility string `json:"visibility"`
}

// setVisibilityHandler 设置自己对某统计项的可见性；visibility=default 等价于重置。
func setVisibilityHandler(c *gin.Context) *errs.Error {
	definitionID, err := httpx.ParseID(c, "definitionID", "统计项")
	if err != nil {
		return err
	}

	var req setVisibilityRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		return err
	}

	raw := strings.ToLower(strings.TrimSpace(req.Visibility))
	var visibility *model.Visibility
	if raw != "" && raw != "default" {
		value := model.Visibility(raw)
		if err := validation.ValidateVisibility(value); err != nil {
			return err
		}
		visibility = &value
	} else if raw == "" {
		return errs.BadRequestError().AppendDetails("未提供可见性")
	}

	claims := httpx.MustGetClaims(c)
	info, err := statsvc.SetVisibility(c.Request.Context(), claims, claims.UserID, definitionID, visibility)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, info)
	return nil
}

// resetVisibilityHandler 清除自己的可见性覆盖，回到统计定义默认值。
func resetVisibilityHandler(c *gin.Context) *errs.Error {
	definitionID, err := httpx.ParseID(c, "definitionID", "统计项")
	if err != nil {
		return err
	}

	claims := httpx.MustGetClaims(c)
	info, err := statsvc.SetVisibility(c.Request.Context(), claims, claims.UserID, definitionID, nil)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, info)
	return nil
}

// getVisibilityHandler 管理侧查看某用户某统计项的可见性与来源；本人也可查询。
func getVisibilityHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)
	targetUserID, err := httpx.ParseID(c, "userID", "用户")
	if err != nil {
		return err
	}
	definitionID, err := httpx.ParseID(c, "definitionID", "统计项")
	if err != nil {
		return err
	}

	if err := httpx.EnsureUserExists(c, targetUserID); err != nil {
		return err
	}

	info, err := statsvc.GetVisibility(c.Request.Context(), claims, targetUserID, definitionID)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, info)
	return nil
}
