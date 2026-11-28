package experience

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/errs"
	experiencesvc "fdfz-student-id/internal/service/experience"
)

// levelsHandler 返回全部等级门槛，供客户端渲染等级表。
func levelsHandler(c *gin.Context) *errs.Error {
	c.JSON(http.StatusOK, gin.H{
		"max_level": experiencesvc.MaxLevel,
		"levels":    experiencesvc.Levels(),
	})
	return nil
}
