// Package filestore 封装对 filestore 的调用：上传、删除与带签名的访问地址。
//
// 上传走内网接口；managed 文件的删除走公网合并端点。调用时使用 HMAC-SHA256
// 令牌（见 token.go），令牌放在 Authorization: Bearer 头中。filestore 返回的
// 错误对象会原样透传，调用方可按 HTTPCode 区分 404 等业务状态。
package filestore

import (
	"encoding/json/v2"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/platform/cfg"
)

// requestTimeout 是单次 filestore 调用的超时时间。
const requestTimeout = 30 * time.Second

// httpClient 是调用 filestore 的共享 HTTP 客户端。
// filestore 是内部服务，显式禁用系统 HTTP 代理，避免本地 HTTP_PROXY 把内部请求
// 转给代理后返回 502。
var httpClient = newHTTPClient()

func newHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &http.Client{Timeout: requestTimeout, Transport: transport}
}

// send 发送已构造好的请求并解析响应；状态码非 200 时优先透传 filestore 的错误对象。
// failure 是追加到错误 details 末尾的用户可见文案。
func send(req *http.Request, failure string) *errs.Error {
	res, err := httpClient.Do(req)
	if err != nil {
		return errs.CreateAndLogInternalError(err, "Failed to send filestore request").AppendDetails("请求发送失败", failure)
	}
	defer func() {
		if err := res.Body.Close(); err != nil {
			slog.Warn("Failed to close filestore response body", "error", err)
		}
	}()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return errs.CreateAndLogInternalError(err, "Failed to read filestore response").AppendDetails("读取响应失败", failure)
	}
	if res.StatusCode == http.StatusOK {
		return nil
	}

	// 非 200：filestore 的错误体是 errs.ErrorInfo，解析失败时退化为通用错误。
	var info errs.ErrorInfo
	if err := json.Unmarshal(body, &info); err != nil || info.Error == "" {
		slog.Warn("Failed to parse filestore error response", "status", res.StatusCode, "body", string(body))
		return errs.CreateError(res.StatusCode, "filestore_error").AppendDetails(failure)
	}
	return &errs.Error{HTTPCode: res.StatusCode, Info: info}
}

// internalEndpoint 拼接 filestore 内部接口地址。
func internalEndpoint(parts ...string) (string, *errs.Error) {
	endpoint, err := url.JoinPath(cfg.C.FilestoreInternalEndpoint, parts...)
	if err != nil {
		return "", errs.CreateAndLogInternalError(err, "Failed to build filestore endpoint").AppendDetails("URL 路径拼接失败")
	}
	return endpoint, nil
}

// publicEndpoint 拼接 filestore 公网接口地址。
func publicEndpoint(parts ...string) (string, *errs.Error) {
	endpoint, err := url.JoinPath(cfg.C.FilestorePublicEndpoint, parts...)
	if err != nil {
		return "", errs.CreateAndLogInternalError(err, "Failed to build filestore endpoint").AppendDetails("URL 路径拼接失败")
	}
	return endpoint, nil
}

// validateSlug 要求 slug 以 / 开头；extra 会追加到错误 details。
func validateSlug(slug string, extra ...string) *errs.Error {
	if !strings.HasPrefix(slug, "/") {
		return errs.BadRequestError().AppendDetails(append([]string{"Slug 格式错误"}, extra...)...)
	}
	return nil
}
