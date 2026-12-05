package filestore

import (
	"context"
	"net/http"

	"fdfz-student-id/internal/errs"
)

// DeleteFile 调用 filestore 合并后的公网删除接口删除指定 slug 的文件。
// 404 等下游错误会以 filestore 的错误对象透传，调用方可根据 HTTP 状态码区分「文件不存在」。
func DeleteFile(ctx context.Context, slug string) *errs.Error {
	if err := validateSlug(slug, "文件删除失败"); err != nil {
		return err
	}

	// 签发上传令牌（删除接口复用上传令牌）
	token, err := CreateUploadToken(slug)
	if err != nil {
		return err.AppendDetails("文件删除失败")
	}

	endpoint, err := publicEndpoint("/api/v1/files/file", slug)
	if err != nil {
		return err.AppendDetails("文件删除失败")
	}

	req, e := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if e != nil {
		return errs.CreateAndLogInternalError(e, "Failed to create delete request").AppendDetails("文件删除请求创建失败")
	}
	req.Header.Set("Authorization", "Bearer "+token)

	return send(req, "文件删除失败")
}
