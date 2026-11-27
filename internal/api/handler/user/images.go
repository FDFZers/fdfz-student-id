package user

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/guregu/null/v6"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/platform/fileutils"
	filestoresvc "fdfz-student-id/internal/service/filestore"
	permsvc "fdfz-student-id/internal/service/perm"
	"fdfz-student-id/internal/validation"
)

// maxProfileImageBytes 是头像/背景图的上传上限，路由的 LimitSize 复用同一数值。
const maxProfileImageBytes int64 = 5 << 20

// profileImageKind 描述一种资料图片（头像/背景图）在表单、filestore 路径与错误文案中的命名。
type profileImageKind struct {
	Field string // multipart 上传表单字段名
	Slug  string // filestore 路径中的类型段（avatars/banners）
	Item  string // 面向用户的中文名词
}

func (k profileImageKind) slug(userID int64) string {
	return "/student_id/" + k.Slug + "/" + strconv.FormatInt(userID, 10)
}

// 资料图片的两种类型配置。
var (
	avatarImage = profileImageKind{
		Field: "avatar",
		Slug:  "avatars",
		Item:  "头像",
	}
	bannerImage = profileImageKind{
		Field: "banner",
		Slug:  "banners",
		Item:  "背景图",
	}
)

// setAvatarHandler 设置头像，转交 setProfileImageHandler 处理。
func setAvatarHandler(c *gin.Context) *errs.Error { return setProfileImageHandler(c, avatarImage) }

// setBannerHandler 设置背景图，转交 setProfileImageHandler 处理。
func setBannerHandler(c *gin.Context) *errs.Error { return setProfileImageHandler(c, bannerImage) }

// getAvatarHandler 获取头像，转交 serveProfileImage 重定向到 filestore。
func getAvatarHandler(c *gin.Context) *errs.Error { return serveProfileImage(c, avatarImage) }

// getBannerHandler 获取背景图，转交 serveProfileImage 重定向到 filestore。
func getBannerHandler(c *gin.Context) *errs.Error { return serveProfileImage(c, bannerImage) }

// deleteAvatarHandler 删除头像，转交 deleteProfileImageHandler 处理。
func deleteAvatarHandler(c *gin.Context) *errs.Error {
	return deleteProfileImageHandler(c, avatarImage)
}

// deleteBannerHandler 删除背景图，转交 deleteProfileImageHandler 处理。
func deleteBannerHandler(c *gin.Context) *errs.Error {
	return deleteProfileImageHandler(c, bannerImage)
}

// setProfileImageHandler 设置资料图片：JSON 请求按 SHA-512 复用已有内容，multipart 请求上传文件。
// 设置自己需要 user.profile.update.basic，设置他人需要 users.profile.update.basic；同一用户仅保留一张，按 upsert 覆盖。
// 文件名由服务端生成，不信任客户端文件名；复用路径的 Content-Type 来自调用方声明并复核白名单。
func setProfileImageHandler(c *gin.Context, kind profileImageKind) *errs.Error {
	if c.ContentType() == "application/json" {
		return reuseProfileImageHandler(c, kind)
	}

	targetID, err := authorizeProfileImage(c)
	if err != nil {
		return err
	}

	form, e := c.MultipartForm()
	if e != nil {
		return errs.BadRequestError().AppendDetails("请求解析失败")
	}

	fileHeader, mimeType, extension, err := validation.ValidateImageUpload(form.File[kind.Field], kind.Item)
	if err != nil {
		return err
	}

	// 上传到 filestore：路径固定为 /student_id/{avatars|banners}/{userID}，同路径覆盖

	if err := filestoresvc.UploadFile(c.Request.Context(), fileHeader, &filestoresvc.StoreFileReq{
		Slug:         kind.slug(targetID),
		FileName:     strconv.FormatInt(targetID, 10) + extension,
		ContentType:  null.StringFrom(mimeType),
		ShouldUpsert: true,
		AppID:        null.IntFrom(1),
		UserID:       null.IntFrom(targetID),
	}); err != nil {
		return err
	}

	httpx.RespondOK(c)
	return nil
}

// authorizeProfileImage 校验设置资料图片的权限与目标用户存在性，返回目标用户 ID。
func authorizeProfileImage(c *gin.Context) (int64, *errs.Error) {
	claims := httpx.MustGetClaims(c)
	targetID, err := httpx.ParseUserID(c, claims.UserID, "id")
	if err != nil {
		return 0, err
	}

	var allowed bool
	if targetID == claims.UserID {
		allowed = permsvc.HasPermission(claims, permsvc.PermUserProfileUpdateBasic)
	} else {
		allowed = permsvc.HasPermission(claims, permsvc.PermUsersProfileUpdateBasic)
	}
	if !allowed {
		return 0, errs.PermissionDeniedError().AppendDetails("权限不足").Seal()
	}

	if err := httpx.EnsureUserExists(c, targetID); err != nil {
		return 0, err
	}
	return targetID, nil
}

type reuseProfileImageReq struct {
	SHA512      string `json:"sha512"`
	ContentType string `json:"content_type"`
}

// reuseProfileImageHandler 只凭 SHA-512 复用 filestore 中已有的内容，浏览器无需上传文件。
func reuseProfileImageHandler(c *gin.Context, kind profileImageKind) *errs.Error {
	targetID, err := authorizeProfileImage(c)
	if err != nil {
		return err
	}

	var req reuseProfileImageReq
	if bindErr := httpx.BindJSON(c, &req); bindErr != nil {
		return bindErr
	}
	if !fileutils.ValidSHA512(req.SHA512) {
		return errs.BadRequestError().AppendDetails("SHA512 格式错误")
	}
	extension, err := validation.ValidateImageContentType(req.ContentType)
	if err != nil {
		return err
	}

	reused, reuseErr := filestoresvc.ReuseFile(c.Request.Context(), req.SHA512, &filestoresvc.StoreFileReq{
		Slug:         kind.slug(targetID),
		FileName:     strconv.FormatInt(targetID, 10) + extension,
		ContentType:  null.StringFrom(req.ContentType),
		ShouldUpsert: true,
		AppID:        null.IntFrom(1),
		UserID:       null.IntFrom(targetID),
		MaxBytes:     maxProfileImageBytes,
	})
	if reuseErr != nil {
		return reuseErr
	}
	if !reused {
		return errs.UploadRequiredError().AppendDetails("文件不存在，需要上传").Seal()
	}

	httpx.RespondOK(c)
	return nil
}

// serveProfileImage 获取资料图片：校验权限与目标用户存在性后，302 重定向到带签名的 filestore 地址。
// 注意：这里不检查文件是否真实存在，文件缺失时由 filestore 返回 404。
func serveProfileImage(c *gin.Context, kind profileImageKind) *errs.Error {
	claims := httpx.MustGetClaims(c)

	targetID, err := httpx.ParseUserID(c, claims.UserID, "id")
	if err != nil {
		return err
	}

	var allowed bool
	if targetID == claims.UserID {
		allowed = permsvc.HasPermission(claims, permsvc.PermUserProfileReadBasic)
	} else {
		allowed = permsvc.HasPermission(claims, permsvc.PermUsersProfileReadBasic)
	}
	if !allowed {
		return errs.PermissionDeniedError().AppendDetails("权限不足").Seal()
	}

	if err := httpx.EnsureUserExists(c, targetID); err != nil {
		return err
	}

	// 构建带下载令牌的 filestore 地址并重定向

	slug := kind.slug(targetID)
	fileURL, err := filestoresvc.BuildFileURL(slug)
	if err != nil {
		return err
	}

	c.Redirect(http.StatusFound, fileURL)
	return nil
}

// deleteProfileImageHandler 删除资料图片：校验权限与目标用户存在性后调用 filestore 删除固定路径的文件。
// 未设置过图片时 filestore 返回 404，这里转换为「未设置头像/未设置背景图」。
func deleteProfileImageHandler(c *gin.Context, kind profileImageKind) *errs.Error {
	claims := httpx.MustGetClaims(c)

	targetID, err := httpx.ParseUserID(c, claims.UserID, "id")
	if err != nil {
		return err
	}

	var allowed bool
	if targetID == claims.UserID {
		allowed = permsvc.HasPermission(claims, permsvc.PermUserProfileUpdateBasic)
	} else {
		allowed = permsvc.HasPermission(claims, permsvc.PermUsersProfileUpdateBasic)
	}
	if !allowed {
		return errs.PermissionDeniedError().AppendDetails("权限不足").Seal()
	}

	if err := httpx.EnsureUserExists(c, targetID); err != nil {
		return err
	}

	// 删除 filestore 中的固定路径文件；文件不存在视为「未设置」

	slug := kind.slug(targetID)
	if err := filestoresvc.DeleteFile(c.Request.Context(), slug); err != nil {
		if err.HTTPCode == http.StatusNotFound {
			return errs.NotFoundError().AppendDetails("未设置" + kind.Item)
		}
		return err
	}

	httpx.RespondOK(c)
	return nil
}
