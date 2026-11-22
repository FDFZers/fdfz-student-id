package router

import (
	"testing"

	"github.com/gin-gonic/gin"
)

// TestInitRouterRegistersAllRoutes 验证路由注册不会因为静态路径与参数路径冲突而 panic，
// 并确认统计接口的实际路径与设计一致。
func TestInitRouterRegistersAllRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()

	InitRouter(r)

	routes := r.Routes()
	if len(routes) == 0 {
		t.Fatal("expected routes to be registered")
	}

	registered := make(map[string]struct{}, len(routes))
	for _, route := range routes {
		registered[route.Method+" "+route.Path] = struct{}{}
	}
	for _, want := range []string{
		"GET /api/v1/stats/info",
		"GET /api/v1/stats/info/sidebar",
		"GET /api/v1/stats/info/:id",
		"GET /api/v1/stats/info/:id/sidebar",
		"PUT /api/v1/stats/pin",
		"POST /api/v1/stats/pins/:id",
		"PUT /api/v1/stats/pins/:id",
		"DELETE /api/v1/stats/pins/:id",
		"PATCH /api/v1/stats/visibility/:definitionID",
		"DELETE /api/v1/stats/visibility/:definitionID",
		"GET /api/v1/stats/visibilities/:userID/:definitionID",
		"GET /api/v1/stats/values",
		"GET /api/v1/stats/values/:userID",
		"POST /api/v1/stats/values/:userID",
		"DELETE /api/v1/stats/values/:userID",
		"GET /api/internal/app/:appID/stats",
		"POST /api/internal/app/:appID/stats",
		"PUT /api/internal/app/:appID/stats/order",
		"PATCH /api/internal/app/:appID/stats/:statID",
		"DELETE /api/internal/app/:appID/stats/:statID",
	} {
		if _, ok := registered[want]; !ok {
			t.Errorf("missing route %s", want)
		}
	}
}
