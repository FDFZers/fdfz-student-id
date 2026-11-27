package app

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/guregu/null/v6"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	"fdfz-student-id/internal/platform/fileutils"
	appsvc "fdfz-student-id/internal/service/app"
	filestoresvc "fdfz-student-id/internal/service/filestore"
	"fdfz-student-id/internal/validation"
)

const appIconSlugPrefix = "/student_id/app_icons/"

// maxAppIconBytes 是应用图标的上传上限，路由的 LimitSize 复用同一数值。
const maxAppIconBytes int64 = 5 << 20

func appIconSlug(appID int64) string {
	return appIconSlugPrefix + strconv.FormatInt(appID, 10)
}

// setIconHandler 上传应用图标：管理员与应用所有者均可操作。
// JSON 请求按 SHA-512 复用 filestore 中已有的内容，multipart 请求上传文件。
func setIconHandler(c *gin.Context) *errs.Error {
	a, err := managedApp(c, true)
	if err != nil {
		return err
	}

	if c.ContentType() == "application/json" {
		return reuseIconHandler(c, a)
	}

	form, e := c.MultipartForm()
	if e != nil {
		return errs.BadRequestError().AppendDetails("请求解析失败")
	}

	fileHeader, mimeType, extension, err := validation.ValidateImageUpload(form.File["icon"], "图标")
	if err != nil {
		return err
	}

	appID := strconv.FormatInt(a.ID, 10)
	if err := filestoresvc.UploadFile(c.Request.Context(), fileHeader, &filestoresvc.StoreFileReq{
		Slug:         appIconSlug(a.ID),
		FileName:     appID + extension,
		Description:  "OAuth 应用图标",
		ContentType:  null.StringFrom(mimeType),
		ShouldUpsert: true,
		AppID:        null.IntFrom(a.ID),
	}); err != nil {
		return err
	}

	respondApp(c, a)
	return nil
}

// reuseIconHandler 只凭 SHA-512 复用 filestore 中已有的内容，浏览器无需上传文件。
func reuseIconHandler(c *gin.Context, a *model.OAuthApp) *errs.Error {
	var req struct {
		SHA512      string `json:"sha512"`
		ContentType string `json:"content_type"`
	}
	if err := httpx.BindJSON(c, &req); err != nil {
		return err
	}
	if !fileutils.ValidSHA512(req.SHA512) {
		return errs.BadRequestError().AppendDetails("SHA512 格式错误")
	}
	extension, err := validation.ValidateImageContentType(req.ContentType)
	if err != nil {
		return err
	}

	reused, reuseErr := filestoresvc.ReuseFile(c.Request.Context(), req.SHA512, &filestoresvc.StoreFileReq{
		Slug:         appIconSlug(a.ID),
		FileName:     strconv.FormatInt(a.ID, 10) + extension,
		Description:  "OAuth 应用图标",
		ContentType:  null.StringFrom(req.ContentType),
		ShouldUpsert: true,
		AppID:        null.IntFrom(a.ID),
		MaxBytes:     maxAppIconBytes,
	})
	if reuseErr != nil {
		return reuseErr
	}
	if !reused {
		return errs.UploadRequiredError().AppendDetails("文件不存在，需要上传").Seal()
	}

	respondApp(c, a)
	return nil
}

func deleteIconHandler(c *gin.Context) *errs.Error {
	a, err := managedApp(c, true)
	if err != nil {
		return err
	}

	if err := filestoresvc.DeleteFile(c.Request.Context(), appIconSlug(a.ID)); err != nil {
		if err.HTTPCode == http.StatusNotFound {
			return errs.NotFoundError().AppendDetails("未设置图标")
		}
		return err
	}

	respondApp(c, a)
	return nil
}

func getIconHandler(c *gin.Context) *errs.Error {
	appID, err := httpx.ParseID(c, "appID", "应用")
	if err != nil {
		return err
	}

	a, err := appsvc.GetAppByID(c.Request.Context(), appID)
	if err != nil {
		return err
	}
	if a == nil {
		return errs.NotFoundError().AppendDetails("应用不存在")
	}

	fileURL, err := filestoresvc.BuildFileURL(appIconSlug(appID))
	if err != nil {
		return err
	}

	c.Redirect(http.StatusFound, fileURL)
	return nil
}
