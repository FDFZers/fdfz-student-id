package presence

import (
	"context"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	permsvc "fdfz-student-id/internal/service/perm"
	"fdfz-student-id/internal/util/handling"
)

// CanView 判断当前令牌是否可以查看目标用户的在线状态。
// 本人使用 user.presence.read；他人使用 users.presence.read.allowed，
// 拥有 users.presence.read 时可跳过可见性限制。非本人时再按 presence 可见性判断。
func CanView(
	ctx context.Context,
	claims *model.RegisteredTokenClaims,
	target *model.User,
) (bool, *errs.Error) {
	if claims == nil || target == nil || target.DeletedAt.Valid {
		return false, nil
	}

	var allowed bool
	if claims.UserID == target.ID {
		allowed = permsvc.HasPermission(claims, permsvc.PermUserPresenceRead)
	} else {
		allowed = permsvc.HasPermission(claims, permsvc.PermUsersPresenceReadAllowed)
	}
	if !allowed {
		return false, nil
	}
	if claims.UserID == target.ID {
		return true, nil
	}

	// users.presence.read 是无视可见性的管理员级权限。
	if permsvc.HasPermission(claims, permsvc.PermUsersPresenceRead) {
		return true, nil
	}
	return handling.CanViewVisibility(ctx, claims.UserID, target.ID, target.Visibilities.Presence)
}
