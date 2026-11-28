package dto

import (
	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/model"
)

// RegisterRequestJSON 渲染注册申请详情。
func RegisterRequestJSON(request *model.RegisterRequest) gin.H {
	return gin.H{
		"id":               request.ID,
		"type":             request.Type,
		"student_num":      request.StudentNum,
		"real_name":        request.RealName,
		"school":           request.School,
		"username":         request.Username,
		"nickname":         request.Nickname,
		"created_at":       request.CreatedAt,
		"status":           request.Status,
		"created_user_id":  request.CreatedUserID,
		"reviewer_user_id": request.ReviewerUserID,
		"review_comment":   request.ReviewComment,
		"reviewed_at":      request.ReviewedAt,
	}
}

func RegisterRequestStatusJSON(request *model.RegisterRequest) gin.H {
	return gin.H{
		"status":         request.Status,
		"review_comment": request.ReviewComment,
		"reviewed_at":    request.ReviewedAt,
	}
}
