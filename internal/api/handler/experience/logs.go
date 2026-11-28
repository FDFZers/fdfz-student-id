package experience

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	experiencesvc "fdfz-student-id/internal/service/experience"
	searchsvc "fdfz-student-id/internal/service/search"
)

// logsHandler 分页返回当前用户的经验变动记录。
func logsHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)

	limit, offset := searchsvc.ParseQueryPagination(c)
	logs, count, err := experiencesvc.ListLogs(c.Request.Context(), claims.UserID, limit, offset)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, gin.H{
		"count": count,
		"logs":  logs,
	})
	return nil
}
