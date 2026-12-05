package filestore

import (
	"net/url"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/platform/cfg"
)

// BuildFileURL 拼接文件下载地址（携带下载令牌）。
func BuildFileURL(slug string) (string, *errs.Error) {
	return buildURL(slug)
}

// BuildInfoURL 拼接文件信息查询地址（携带下载令牌）。
// 注意：当前仓库内暂无调用方，保留给后续查询文件元数据的场景。
func BuildInfoURL(slug string) (string, *errs.Error) {
	endpoint, err := buildURL(slug)
	if err != nil {
		return "", err
	}
	return endpoint + "&info=1", nil
}

// buildURL 拼接「FILESTORE_PUBLIC_ENDPOINT/api/v1/file/{slug}?token=...」。
// slug 必须以 / 开头。
func buildURL(slug string) (string, *errs.Error) {
	if err := validateSlug(slug); err != nil {
		return "", err
	}

	token, err := CreateDownloadToken(slug)
	if err != nil {
		return "", err
	}

	endpoint, e := url.JoinPath(cfg.C.FilestorePublicEndpoint, "/api/v1/file", slug)
	if e != nil {
		return "", errs.CreateAndLogInternalError(e, "Failed to build file URL").AppendDetails("URL 路径拼接失败")
	}

	query := url.Values{"token": {token}}
	return endpoint + "?" + query.Encode(), nil
}
