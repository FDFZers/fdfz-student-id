package user

import (
	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/api/middleware"
	permsvc "fdfz-student-id/internal/service/perm"
)

// InitRoutes 注册用户域全部路由：api 为用户侧接口，internal 为内部管理接口。
// 端点级失败文案由各路由的 httpx.Wrap 追加，处理器内部只追加具体原因。
func InitRoutes(api, internal *gin.RouterGroup) {
	a := api.Group("/user")
	i := internal.Group("/user")

	a.GET("/profile", middleware.RequireToken(), httpx.Wrap("获取用户信息失败", getUserProfileByIDHandler))
	a.GET("/profile/id/:id", middleware.RequireToken(), httpx.Wrap("获取用户信息失败", getUserProfileByIDHandler))
	a.GET("/profile/username/:username", middleware.RequireToken(), httpx.Wrap("获取用户信息失败", getUserProfileByUsernameHandler))

	a.PATCH("/profile", middleware.RequireToken(), httpx.Wrap("用户信息修改失败", updateUserProfileHandler))
	a.PATCH("/profile/id/:id", middleware.RequireToken(), httpx.Wrap("用户信息修改失败", updateUserProfileHandler))

	// 曾用用户名：读取自己需 user.username.read.history（可被 OAuth 应用申请），读取他人需 users.username.read.history
	a.GET("/username/history", middleware.RequirePermission(permsvc.PermUserUsernameHistoryRead), httpx.Wrap("曾用用户名获取失败", getUsernameHistoryHandler))
	a.GET("/username/history/:id", middleware.RequirePermission(permsvc.PermUsersUsernameHistoryRead), httpx.Wrap("曾用用户名获取失败", getUsernameHistoryHandler))

	a.GET("/avatar", middleware.RequireToken(), httpx.Wrap("头像获取失败", getAvatarHandler))
	a.GET("/avatar/:id", middleware.RequireToken(), httpx.Wrap("头像获取失败", getAvatarHandler))

	a.GET("/banner", middleware.RequireToken(), httpx.Wrap("背景图获取失败", getBannerHandler))
	a.GET("/banner/:id", middleware.RequireToken(), httpx.Wrap("背景图获取失败", getBannerHandler))

	a.PUT("/avatar", middleware.RequireToken(), middleware.LimitSize(maxProfileImageBytes), httpx.Wrap("头像设置失败", setAvatarHandler))
	a.PUT("/avatar/:id", middleware.RequireToken(), middleware.LimitSize(maxProfileImageBytes), httpx.Wrap("头像设置失败", setAvatarHandler))

	a.PUT("/banner", middleware.RequireToken(), middleware.LimitSize(maxProfileImageBytes), httpx.Wrap("背景图设置失败", setBannerHandler))
	a.PUT("/banner/:id", middleware.RequireToken(), middleware.LimitSize(maxProfileImageBytes), httpx.Wrap("背景图设置失败", setBannerHandler))

	a.DELETE("/avatar", middleware.RequireToken(), httpx.Wrap("头像删除失败", deleteAvatarHandler))
	a.DELETE("/avatar/:id", middleware.RequireToken(), httpx.Wrap("头像删除失败", deleteAvatarHandler))

	a.DELETE("/banner", middleware.RequireToken(), httpx.Wrap("背景图删除失败", deleteBannerHandler))
	a.DELETE("/banner/:id", middleware.RequireToken(), httpx.Wrap("背景图删除失败", deleteBannerHandler))

	a.GET("/search/info", middleware.RequirePermission(permsvc.PermUsersList), httpx.Wrap("用户搜索失败", searchInfoHandler))
	a.POST("/search/query", middleware.RequirePermission(permsvc.PermUsersList), httpx.Wrap("用户搜索失败", searchQueryHandler))

	// 管理员直接创建账号，不经过注册申请审核流程
	i.POST("", middleware.RequirePermission(permsvc.PermUsersCreate), httpx.Wrap("用户创建失败", createUserHandler))

	i.GET("/ban/:id", middleware.RequireToken(), httpx.Wrap("用户封禁信息获取失败", getUserBanHandler))
	i.POST("/ban/:id", middleware.RequirePermission(permsvc.PermUsersBanWrite), httpx.Wrap("用户封禁失败", banUserHandler))
	i.DELETE("/ban/:id", middleware.RequirePermission(permsvc.PermUsersBanWrite), httpx.Wrap("用户解封失败", unbanUserHandler))

	a.GET("/relation/list/following", middleware.RequireToken(), httpx.Wrap("关注列表获取失败", getFollowingsHandler))
	a.GET("/relation/list/followers", middleware.RequireToken(), httpx.Wrap("粉丝列表获取失败", getFollowersHandler))
	a.GET("/relation/list/friends", middleware.RequireToken(), httpx.Wrap("好友列表获取失败", getFriendsHandler))
	a.GET("/relation/list/following/:id", middleware.RequireToken(), httpx.Wrap("关注列表获取失败", getFollowingsHandler))
	a.GET("/relation/list/followers/:id", middleware.RequireToken(), httpx.Wrap("粉丝列表获取失败", getFollowersHandler))
	a.GET("/relation/list/friends/:id", middleware.RequireToken(), httpx.Wrap("好友列表获取失败", getFriendsHandler))
	a.GET("/relation/count/following", middleware.RequireToken(), httpx.Wrap("关注列表获取失败", countFollowingsHandler))
	a.GET("/relation/count/followers", middleware.RequireToken(), httpx.Wrap("粉丝列表获取失败", countFollowersHandler))
	a.GET("/relation/count/friends", middleware.RequireToken(), httpx.Wrap("好友列表获取失败", countFriendsHandler))
	a.GET("/relation/count/following/:id", middleware.RequireToken(), httpx.Wrap("关注列表获取失败", countFollowingsHandler))
	a.GET("/relation/count/followers/:id", middleware.RequireToken(), httpx.Wrap("粉丝列表获取失败", countFollowersHandler))
	a.GET("/relation/count/friends/:id", middleware.RequireToken(), httpx.Wrap("好友列表获取失败", countFriendsHandler))
	a.POST("/relation/follow/:id", middleware.RequireToken(), httpx.Wrap("关注失败", followUserHandler))
	a.DELETE("/relation/follow/:id", middleware.RequireToken(), httpx.Wrap("取消关注失败", unfollowUserHandler))
	a.GET("/relation/query/:id", middleware.RequirePermission(permsvc.PermUserRelationRead), httpx.Wrap("关注关系获取失败", getFollowStatusHandler))
	i.POST("/relation/follow/:userID/:id", middleware.RequireToken(), httpx.Wrap("关注失败", followUserHandler))
	i.DELETE("/relation/follow/:userID/:id", middleware.RequireToken(), httpx.Wrap("取消关注失败", unfollowUserHandler))
}
