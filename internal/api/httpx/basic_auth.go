package httpx

import (
	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/errs"
)

// AppBasicAuth 从 Authorization: Basic 读取应用 namespace 与客户端密钥。
// 只负责解析请求头，是否允许空密钥或密钥是否正确由 OAuth 服务判断。
func AppBasicAuth(c *gin.Context) (string, string, *errs.Error) {
	appNamespace, clientSecret, ok := c.Request.BasicAuth()
	if !ok {
		return "", "", errs.InvalidTokenError().AppendDetails("客户端认证失败").Seal()
	}
	return appNamespace, clientSecret, nil
}
