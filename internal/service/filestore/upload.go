package filestore

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"mime/multipart"
	"net/http"
	"os"
	"strings"

	"github.com/guregu/null/v6"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/platform/fileutils"
	"fdfz-student-id/internal/platform/storage"
)

// StoreFileReq 是上传到 filestore 的请求体。
// 注意：FilePath 是相对 SHARED_DIR 的路径，SHA512 由本地临时文件计算，供 filestore 校验。
type StoreFileReq struct {
	Slug         string      `json:"slug"`          // 文件 slug，必须以 / 开头，如 /student_id/avatars/1
	FilePath     string      `json:"file_path"`     // 相对 SHARED_DIR 的文件路径，由 storage.UploadTempPath 生成
	FileName     string      `json:"file_name"`     // 展示用文件名（含扩展名）
	Description  string      `json:"description"`   // 文件描述
	ContentType  null.String `json:"content_type"`  // 客户端声明的 MIME 类型，可为空
	SHA512       null.String `json:"sha512"`        // 文件内容的 SHA-512，供 filestore 校验完整性
	ShouldUpsert bool        `json:"should_upsert"` // slug 已存在时是否覆盖
	ShouldCopy   bool        `json:"should_copy"`   // 透传 filestore 的 should_copy 选项，语义由下游定义
	MaxBytes     int64       `json:"max_bytes"`     // 复用模式下允许的最大 blob 大小，0 表示不限制
	UserID       null.Int64  `json:"user_id"`       // 关联用户 ID，可为空
	AppID        null.Int64  `json:"app_id"`        // 关联应用 ID，可为空
}

// validateStoreReq 校验上传请求的基础字段：请求非空且 slug 以 / 开头。
func validateStoreReq(request *StoreFileReq) *errs.Error {
	if request == nil {
		return errs.CreateAndLogInternalError(errors.New("nil upload request"), "File upload request is nil").AppendDetails("未提供文件上传请求", "文件上传失败")
	}
	return validateSlug(request.Slug, "文件上传失败")
}

// UploadFile 把 multipart 文件先写入 SHARED_DIR 下的临时文件，再调用 filestore 内部上传接口。
// 会返回 filestore 的错误对象（保留其 HTTP 状态码与 details）；请求结束后删除本地临时文件。
// 注意：文件大小由调用方的限流中间件控制，本函数不做大小校验。
func UploadFile(ctx context.Context, fileHeader *multipart.FileHeader, request *StoreFileReq) *errs.Error {
	if err := validateStoreReq(request); err != nil {
		return err
	}
	if fileHeader == nil {
		return errs.CreateAndLogInternalError(errors.New("nil file header"), "File header is nil").AppendDetails("未提供文件", "文件上传失败")
	}

	// 生成本地临时路径并创建临时文件
	rel, dst, err := storage.UploadTempPath()
	if err != nil {
		return errs.CreateAndLogInternalError(err, "Failed to get temp file path").AppendDetails("临时文件路径获取失败")
	}
	tempWriter, err := fileutils.NewTempWriter(dst, nil)
	if err != nil {
		return errs.CreateAndLogInternalError(err, "Failed to create temp file").AppendDetails("临时文件创建失败")
	}
	defer func() {
		tempWriter.Abort()
		if _, err := os.Stat(dst); errors.Is(err, os.ErrNotExist) {
			return
		}
		if err := os.Remove(dst); err != nil {
			slog.Warn("Failed to remove file", "error", err)
		}
	}()

	// 把请求体文件写入临时文件，同时计算 SHA-512
	file, err := fileHeader.Open()
	if err != nil {
		return errs.CreateAndLogInternalError(err, "Failed to open request file").AppendDetails("请求体文件打开失败")
	}
	defer func() {
		if err := file.Close(); err != nil {
			slog.Warn("Failed to close file", "error", err)
		}
	}()

	if _, err := tempWriter.WriteFrom(file); err != nil {
		return errs.CreateAndLogInternalError(err, "Failed to write temp file").AppendDetails("临时文件写入失败")
	}
	if err := tempWriter.Commit(); err != nil {
		return errs.CreateAndLogInternalError(err, "Failed to commit temp file").AppendDetails("临时文件保存失败")
	}

	r := *request
	r.FilePath = rel
	r.SHA512 = null.StringFrom(tempWriter.SHA512Sum())
	return storeFile(ctx, &r)
}

// UploadExistingFile 让 filestore 直接读取其 UPLOAD_DIR 下已经存在的文件，不再从本地复制。
func UploadExistingFile(ctx context.Context, filePath string, request *StoreFileReq) *errs.Error {
	if err := validateStoreReq(request); err != nil {
		return err
	}
	filePath = strings.TrimSpace(filePath)
	if filePath == "" {
		return errs.BadRequestError().AppendDetails("未提供服务器文件路径", "文件上传失败")
	}
	if strings.HasPrefix(filePath, "/") {
		return errs.BadRequestError().AppendDetails("服务器文件路径必须是相对路径", "文件上传失败")
	}

	r := *request
	r.FilePath = filePath
	r.SHA512 = null.String{} // 让 filestore 从服务器文件计算
	return storeFile(ctx, &r)
}

// ReuseFile 只凭 SHA-512 复用 filestore 中已有的内容，不再写入共享卷。
// 内容不存在时返回 reused=false，调用方应上传文件后改走 UploadFile。
func ReuseFile(ctx context.Context, sha512 string, request *StoreFileReq) (bool, *errs.Error) {
	if err := validateStoreReq(request); err != nil {
		return false, err
	}
	if !fileutils.ValidSHA512(sha512) {
		return false, errs.BadRequestError().AppendDetails("SHA512 格式错误", "文件上传失败")
	}

	r := *request
	r.FilePath = ""
	r.SHA512 = null.StringFrom(sha512)
	r.ShouldCopy = false
	if err := storeFile(ctx, &r); err != nil {
		if err.Info.Error == "blob_missing" {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// storeFile 调用 filestore 内部上传接口；SHA512 为空时由 filestore 自行计算。
func storeFile(ctx context.Context, request *StoreFileReq) *errs.Error {
	if err := validateStoreReq(request); err != nil {
		return err
	}

	// 签发上传令牌
	token, err := CreateUploadToken(request.Slug)
	if err != nil {
		return err.AppendDetails("文件上传失败")
	}

	payload, e := json.Marshal(request)
	if e != nil {
		return errs.CreateAndLogInternalError(e, "Failed to marshal upload request").AppendDetails("请求序列化失败")
	}

	endpoint, err := internalEndpoint("/api/internal/upload/store")
	if err != nil {
		return err.AppendDetails("文件上传失败")
	}

	req, e := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if e != nil {
		return errs.CreateAndLogInternalError(e, "Failed to create upload request").AppendDetails("文件上传请求创建失败")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	return send(req, "文件上传失败")
}
