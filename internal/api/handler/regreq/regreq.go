package regreq

import (
	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/api/middleware"
)

// InitRoutes 注册注册申请相关路由：status 为无需登录的公开查询，其余均在 internal 组。
func InitRoutes(api, internal *gin.RouterGroup) {
	a := api.Group("/register_request")
	i := internal.Group("/register_request")

	a.GET("/status", httpx.Wrap("注册请求状态查询失败", registerRequestStatusHandler))
	i.GET("/detail/:requestID", middleware.RequireToken(), httpx.Wrap("注册请求获取失败", getRegisterRequestHandler))
	i.GET("/detail/:requestID/proof_image", middleware.RequireToken(), httpx.Wrap("佐证图片获取失败", getRegisterRequestProofImageHandler))
	i.POST("/review", middleware.RequireToken(), httpx.Wrap("注册请求审核失败", reviewRegisterHandler))
	i.GET("/search/info", middleware.RequireToken(), httpx.Wrap("注册请求搜索失败", SearchInfoHandler))
	i.POST("/search/query", middleware.RequireToken(), httpx.Wrap("注册请求搜索失败", SearchQueryHandler))
}
