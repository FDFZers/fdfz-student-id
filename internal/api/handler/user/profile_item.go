package user

import "github.com/gin-gonic/gin"

// profileItemID 返回经过 UsersJSON 过滤后仍带基础资料的未注销用户 ID。
// 没有 username 说明调用方无权读取基础资料；deleted 为 true 时不应继续补充在线状态和统计。
func profileItemID(item gin.H) (int64, bool) {
	if _, ok := item["username"]; !ok {
		return 0, false
	}
	if deleted, _ := item["deleted"].(bool); deleted {
		return 0, false
	}
	id, ok := item["id"].(int64)
	return id, ok && id > 0
}
