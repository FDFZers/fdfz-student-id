package security

import (
	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/api/middleware"
	permsvc "fdfz-student-id/internal/service/perm"
)

// 绑定验证码错误次数的 Redis 计数维度，需与 auth 服务中使用的 key 保持一致。
const (
	bindEmailAttemptsKind = "email"
	bindTOTPAttemptsKind  = "totp"
)

// InitRoutes 注册账号安全相关路由。
// api 组为公网 /api/v1，允许用户令牌与已获授权的 OAuth 令牌读取自己的绑定信息；
// internal 组为内部管理接口，承载提权操作、会话管理与他人绑定信息的读写。
// 注意：危险操作要求提权令牌，会话相关接口还叠加了用户组权限校验。
func InitRoutes(api, internal *gin.RouterGroup) {
	self := api.Group("/security")
	group := internal.Group("/security")

	// 绑定信息自助查询：挂在 /api/v1，使用 binding.*（可被 OAuth 应用申请）
	self.GET("/binding/status", middleware.RequirePermission(permsvc.PermBindingReadStatus), httpx.Wrap("绑定状态获取失败", getBindingStatusHandler))
	self.GET("/binding/email", middleware.RequirePermission(permsvc.PermBindingReadEmail), httpx.Wrap("绑定邮箱获取失败", getBindingEmailHandler))
	self.GET("/binding/qq", middleware.RequirePermission(permsvc.PermBindingReadQQ), httpx.Wrap("绑定 QQ 获取失败", getBindingQQHandler))

	// 绑定信息管理：查询他人使用 bindings.read.*，设置或删除使用 bindings.write
	group.GET("/binding/:userID/status", middleware.RequirePermission(permsvc.PermBindingsReadStatus), httpx.Wrap("绑定状态获取失败", getBindingStatusHandler))
	group.GET("/binding/:userID/email", middleware.RequirePermission(permsvc.PermBindingsReadEmail), httpx.Wrap("绑定邮箱获取失败", getBindingEmailHandler))
	group.GET("/binding/:userID/qq", middleware.RequirePermission(permsvc.PermBindingsReadQQ), httpx.Wrap("绑定 QQ 获取失败", getBindingQQHandler))

	// 管理员直接设置或删除他人的绑定，绕过验证码校验
	group.PUT("/binding/:userID/email", middleware.RequirePermission(permsvc.PermBindingsWrite), httpx.Wrap("绑定邮箱设置失败", setBindingEmailHandler))
	group.DELETE("/binding/:userID/email", middleware.RequirePermission(permsvc.PermBindingsWrite), httpx.Wrap("绑定邮箱删除失败", deleteBindingEmailHandler))
	group.PUT("/binding/:userID/qq", middleware.RequirePermission(permsvc.PermBindingsWrite), httpx.Wrap("绑定 QQ 设置失败", setBindingQQHandler))
	group.DELETE("/binding/:userID/qq", middleware.RequirePermission(permsvc.PermBindingsWrite), httpx.Wrap("绑定 QQ 删除失败", deleteBindingQQHandler))

	// 登录二次验证开关：查询只要求访问令牌，修改要求提权令牌；仅影响登录流程，提权仍强制校验
	group.GET("/2fa", middleware.RequireUserToken(), httpx.Wrap("二次验证设置获取失败", getTwoFactorSettingHandler))
	group.PUT("/2fa", middleware.RequireStepupToken(), httpx.Wrap("二次验证设置修改失败", updateTwoFactorSettingHandler))

	// 关闭后任何应用都不能再向该用户发送通知
	group.GET("/app-notifications", middleware.RequireUserToken(), httpx.Wrap("应用通知设置获取失败", getAppNotificationsSettingHandler))
	group.PUT("/app-notifications", middleware.RequireUserToken(), httpx.Wrap("应用通知设置修改失败", updateAppNotificationsSettingHandler))

	// 邮箱、TOTP、QQ 的绑定与解绑
	group.POST("/email/init", middleware.RequireStepupToken(), httpx.Wrap("邮箱绑定失败", emailBindInitHandler))
	group.POST("/email/verify", middleware.RequireStepupToken(), httpx.Wrap("邮箱绑定失败", emailBindVerifyHandler))
	group.DELETE("/email", middleware.RequireStepupToken(), httpx.Wrap("邮箱解绑失败", emailUnbindHandler))
	group.POST("/totp/init", middleware.RequireStepupToken(), httpx.Wrap("TOTP 绑定失败", totpBindInitHandler))
	group.POST("/totp/verify", middleware.RequireStepupToken(), httpx.Wrap("TOTP 绑定失败", totpBindVerifyHandler))
	group.DELETE("/totp", middleware.RequireStepupToken(), httpx.Wrap("TOTP 解绑失败", totpUnbindHandler))
	group.POST("/qq/init", middleware.RequireStepupToken(), httpx.Wrap("QQ 绑定失败", qqBindInitHandler))
	group.POST("/qq/verify", middleware.RequireStepupToken(), httpx.Wrap("QQ 绑定失败", qqBindVerifyHandler))
	group.DELETE("/qq", middleware.RequireStepupToken(), httpx.Wrap("QQ 解绑失败", qqUnbindHandler))

	// 用户名修改：查询配额只要求访问令牌，修改要求提权令牌；任意 365 天内最多 2 次
	group.GET("/username", middleware.RequireToken(), httpx.Wrap("用户名修改状态获取失败", getUsernameChangeStatusHandler))
	group.PUT("/username", middleware.RequireStepupToken(), httpx.Wrap("用户名修改失败", changeUsernameHandler))

	// 修改密码、注销账号与管理员删除用户
	group.POST("/password/change", middleware.RequireStepupToken(), httpx.Wrap("修改密码失败", changePasswordHandler))
	group.PUT("/password/reset/:userID", middleware.RequirePermission(permsvc.PermUsersPasswordWrite), httpx.Wrap("密码重置失败", resetUserPasswordHandler))
	group.DELETE("/account", middleware.RequireStepupToken(), httpx.Wrap("账号注销失败", deleteAccountHandler))
	group.DELETE("/profile/:userID", middleware.RequirePermission(permsvc.PermUsersDelete), httpx.Wrap("用户删除失败", deleteUserHandler))

	// 会话列表与撤销：会话列表只要求访问令牌，撤销要求提权令牌
	group.GET("/session", middleware.RequireToken(), httpx.Wrap("会话列表获取失败", listSessionsHandler))
	group.DELETE("/session", middleware.RequireStepupToken(), httpx.Wrap("会话撤销失败", revokeSessionsHandler))
	group.DELETE("/session/:sessionID", middleware.RequireStepupToken(), httpx.Wrap("会话撤销失败", revokeSessionHandler))

	group.GET("/sessions/:userID", middleware.RequireToken(), httpx.Wrap("会话列表获取失败", listSessionsHandler))
	group.DELETE("/sessions/:userID", middleware.RequireToken(), httpx.Wrap("会话撤销失败", revokeSessionsHandler))
	group.DELETE("/sessions/:userID/:sessionID", middleware.RequireToken(), httpx.Wrap("会话撤销失败", revokeSessionHandler))
}
