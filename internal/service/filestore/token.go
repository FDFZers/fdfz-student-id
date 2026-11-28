//go:generate go tool go-enum --names --values --marshal --sql
package filestore

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/platform/cfg"
)

// FileTokenType 文件令牌类型：upload 上传、download 下载。
// ENUM(upload, download)
type FileTokenType string

// tokenSeparator 分隔令牌中的 Unix 时间戳与 HMAC 签名。
const tokenSeparator = "."

// CreateDownloadToken 为指定 slug 签发下载令牌。
func CreateDownloadToken(slug string) (string, *errs.Error) {
	return CreateTokenAt(slug, FileTokenTypeDownload, time.Now())
}

// CreateUploadToken 为指定 slug 签发上传令牌（删除接口复用该令牌类型）。
func CreateUploadToken(slug string) (string, *errs.Error) {
	return CreateTokenAt(slug, FileTokenTypeUpload, time.Now())
}

// CreateTokenAt 按「Unix 时间戳.签名」格式签发指定类型的文件令牌。
// 注意：tokenType 只能是 upload 或 download，其他取值返回内部错误。
func CreateTokenAt(slug string, tokenType FileTokenType, t time.Time) (string, *errs.Error) {
	if tokenType != FileTokenTypeDownload && tokenType != FileTokenTypeUpload {
		return "", errs.CreateAndLogInternalError(
			errors.New("invalid token type"),
			"Invalid filestore token type",
			"token_type", tokenType,
		).AppendDetails("文件令牌类型不受支持")
	}
	timestamp := t.Unix()
	return strconv.FormatInt(timestamp, 10) + tokenSeparator +
		signSlugToken(cfg.C.FilestoreHMACSecret, slug, tokenType, timestamp), nil
}

// signSlugToken 用 FILESTORE_HMAC_SECRET 对 slug、令牌类型与时间戳做 HMAC-SHA256 签名。
func signSlugToken(secret, slug string, tokenType FileTokenType, timestamp int64) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(slug))
	mac.Write([]byte("\n"))
	mac.Write([]byte(tokenType))
	mac.Write([]byte("\n"))
	mac.Write(strconv.AppendInt(nil, timestamp, 10))
	return hex.EncodeToString(mac.Sum(nil))
}
