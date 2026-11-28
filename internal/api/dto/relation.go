package dto

import (
	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/model"
)

// RelationshipJSON 渲染当前用户与目标用户的关注关系。
func RelationshipJSON(relationship model.Relationship) gin.H {
	return gin.H{"relationship": relationship}
}
