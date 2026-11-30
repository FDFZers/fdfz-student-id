package user

import (
	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/api/middleware"
	permsvc "fdfz-student-id/internal/service/perm"
)

// InitRoutes 注册用户域全部路由：api 为用户自己的接口，internal 为需要 users.* / 非 requestable 权限的接口。
// 端点级失败文案由各路由的 httpx.Wrap 追加，处理器内部只追加具体原因。
func InitRoutes(api, internal *gin.RouterGroup) {
	a := api.Group("/user")
	i := internal.Group("/user")

	// 自己的资料
	a.GET("/profile", middleware.RequireToken(), httpx.Wrap("获取用户信息失败", getUserProfileByIDHandler))
	a.PATCH("/profile", middleware.RequireToken(), httpx.Wrap("用户信息修改失败", updateUserProfileHandler))
	a.GET("/username/history", middleware.RequirePermission(permsvc.PermUserProfileReadBasic), httpx.Wrap("曾用用户名获取失败", getUsernameHistoryHandler))
	i.GET("/username/history/:userID", middleware.RequirePermission(permsvc.PermUsersProfileReadBasic), httpx.Wrap("曾用用户名获取失败", getUsernameHistoryHandler))

	a.GET("/avatar", middleware.RequireToken(), httpx.Wrap("头像获取失败", getAvatarHandler))
	a.GET("/banner", middleware.RequireToken(), httpx.Wrap("背景图获取失败", getBannerHandler))
	a.PUT("/avatar", middleware.RequireToken(), middleware.LimitSize(maxProfileImageBytes), httpx.Wrap("头像设置失败", setAvatarHandler))
	a.PUT("/banner", middleware.RequireToken(), middleware.LimitSize(maxProfileImageBytes), httpx.Wrap("背景图设置失败", setBannerHandler))
	a.DELETE("/avatar", middleware.RequireToken(), httpx.Wrap("头像删除失败", deleteAvatarHandler))
	a.DELETE("/banner", middleware.RequireToken(), httpx.Wrap("背景图删除失败", deleteBannerHandler))

	// 自己的封禁信息与关注关系
	a.GET("/ban", middleware.RequireToken(), httpx.Wrap("用户封禁信息获取失败", getUserBanHandler))
	a.GET("/relation/list/following", middleware.RequireToken(), httpx.Wrap("关注列表获取失败", getFollowingsHandler))
	a.GET("/relation/list/followers", middleware.RequireToken(), httpx.Wrap("粉丝列表获取失败", getFollowersHandler))
	a.GET("/relation/list/friends", middleware.RequireToken(), httpx.Wrap("好友列表获取失败", getFriendsHandler))
	a.GET("/relation/count/following", middleware.RequireToken(), httpx.Wrap("关注列表获取失败", countFollowingsHandler))
	a.GET("/relation/count/followers", middleware.RequireToken(), httpx.Wrap("粉丝列表获取失败", countFollowersHandler))
	a.GET("/relation/count/friends", middleware.RequireToken(), httpx.Wrap("好友列表获取失败", countFriendsHandler))
	a.POST("/relation/follow/:targetUserID", middleware.RequireToken(), httpx.Wrap("关注失败", followUserHandler))
	a.DELETE("/relation/follow/:targetUserID", middleware.RequireToken(), httpx.Wrap("取消关注失败", unfollowUserHandler))
	a.GET("/relation/query/:userID", middleware.RequirePermission(permsvc.PermUserRelationRead), httpx.Wrap("关注关系获取失败", getFollowStatusHandler))

	// 备注名称：自己为他人设置的备注，仅自己可见。
	a.GET("/remarks", middleware.RequirePermission(permsvc.PermUserRemarkRead), httpx.Wrap("备注列表获取失败", listRemarksHandler))
	a.GET("/remarks/:targetUserID", middleware.RequirePermission(permsvc.PermUserRemarkRead), httpx.Wrap("备注获取失败", getRemarkHandler))
	a.PUT("/remarks/:targetUserID", middleware.RequirePermission(permsvc.PermUserRemarkWrite), httpx.Wrap("备注设置失败", setRemarkHandler))
	a.DELETE("/remarks/:targetUserID", middleware.RequirePermission(permsvc.PermUserRemarkWrite), httpx.Wrap("备注删除失败", deleteRemarkHandler))

	// 指定其他用户：资料、图片、曾用名与关系列表均使用 users.* 权限。
	i.GET("/profile/id/:userID", middleware.RequireToken(), httpx.Wrap("获取用户信息失败", getUserProfileByIDHandler))
	i.GET("/profile/username/:username", middleware.RequireToken(), httpx.Wrap("获取用户信息失败", getUserProfileByUsernameHandler))
	i.PATCH("/profile/id/:userID", middleware.RequireToken(), httpx.Wrap("用户信息修改失败", updateUserProfileHandler))

	i.GET("/avatar/:userID", middleware.RequireToken(), httpx.Wrap("头像获取失败", getAvatarHandler))
	i.GET("/banner/:userID", middleware.RequireToken(), httpx.Wrap("背景图获取失败", getBannerHandler))
	i.PUT("/avatar/:userID", middleware.RequireToken(), middleware.LimitSize(maxProfileImageBytes), httpx.Wrap("头像设置失败", setAvatarHandler))
	i.PUT("/banner/:userID", middleware.RequireToken(), middleware.LimitSize(maxProfileImageBytes), httpx.Wrap("背景图设置失败", setBannerHandler))
	i.DELETE("/avatar/:userID", middleware.RequireToken(), httpx.Wrap("头像删除失败", deleteAvatarHandler))
	i.DELETE("/banner/:userID", middleware.RequireToken(), httpx.Wrap("背景图删除失败", deleteBannerHandler))

	i.GET("/search/info", middleware.RequirePermission(permsvc.PermUsersList), httpx.Wrap("用户搜索失败", searchInfoHandler))
	i.POST("/search/query", middleware.RequirePermission(permsvc.PermUsersList), httpx.Wrap("用户搜索失败", searchQueryHandler))

	i.GET("/ban/:userID", middleware.RequireToken(), httpx.Wrap("用户封禁信息获取失败", getUserBanHandler))
	i.POST("/ban/:userID", middleware.RequirePermission(permsvc.PermUsersBanWrite), httpx.Wrap("用户封禁失败", banUserHandler))
	i.DELETE("/ban/:userID", middleware.RequirePermission(permsvc.PermUsersBanWrite), httpx.Wrap("用户解封失败", unbanUserHandler))

	i.GET("/relation/list/following/:userID", middleware.RequireToken(), httpx.Wrap("关注列表获取失败", getFollowingsHandler))
	i.GET("/relation/list/followers/:userID", middleware.RequireToken(), httpx.Wrap("粉丝列表获取失败", getFollowersHandler))
	i.GET("/relation/list/friends/:userID", middleware.RequireToken(), httpx.Wrap("好友列表获取失败", getFriendsHandler))
	i.GET("/relation/count/following/:userID", middleware.RequireToken(), httpx.Wrap("关注列表获取失败", countFollowingsHandler))
	i.GET("/relation/count/followers/:userID", middleware.RequireToken(), httpx.Wrap("粉丝列表获取失败", countFollowersHandler))
	i.GET("/relation/count/friends/:userID", middleware.RequireToken(), httpx.Wrap("好友列表获取失败", countFriendsHandler))
	i.POST("/relation/follow/:userID/:targetUserID", middleware.RequireToken(), httpx.Wrap("关注失败", followUserHandler))
	i.DELETE("/relation/follow/:userID/:targetUserID", middleware.RequireToken(), httpx.Wrap("取消关注失败", unfollowUserHandler))

	// 管理员可读取/修改任意用户为他人设置的备注名称。
	i.GET("/remarks/:userID", middleware.RequirePermission(permsvc.PermUsersRemarkRead), httpx.Wrap("备注列表获取失败", listRemarksHandler))
	i.GET("/remarks/:userID/:targetUserID", middleware.RequirePermission(permsvc.PermUsersRemarkRead), httpx.Wrap("备注获取失败", getRemarkHandler))
	i.PUT("/remarks/:userID/:targetUserID", middleware.RequirePermission(permsvc.PermUsersRemarkWrite), httpx.Wrap("备注设置失败", setRemarkHandler))
	i.DELETE("/remarks/:userID/:targetUserID", middleware.RequirePermission(permsvc.PermUsersRemarkWrite), httpx.Wrap("备注删除失败", deleteRemarkHandler))

	// 管理员直接创建账号，不经过注册申请审核流程
	i.POST("", middleware.RequirePermission(permsvc.PermUsersCreate), httpx.Wrap("用户创建失败", createUserHandler))
}
