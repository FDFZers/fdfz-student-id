package experience

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	experiencesvc "fdfz-student-id/internal/service/experience"
	permsvc "fdfz-student-id/internal/service/perm"
)

// getHandler 返回目标用户的等级与经验；路径参数缺省时查询当前用户。
// 查询自己需要 user.experience.amount.read，查询他人需要 users.experience.amount.read。
func getHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)
	targetID, err := httpx.ParseUserID(c, claims.UserID, "userID")
	if err != nil {
		return err
	}

	var allowed bool
	if claims.UserID == targetID {
		allowed = permsvc.HasPermission(claims, permsvc.PermUserExperienceAmountRead)
	} else {
		allowed = permsvc.HasPermission(claims, permsvc.PermUsersExperienceAmountRead)
	}
	if !allowed {
		return errs.PermissionDeniedError().AppendDetails("权限不足").Seal()
	}

	progress, err := experiencesvc.Get(c.Request.Context(), targetID)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, progress)
	return nil
}
