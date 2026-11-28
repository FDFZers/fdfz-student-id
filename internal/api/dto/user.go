package dto

import (
	"context"
	"log/slog"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/authz"
	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	experiencesvc "fdfz-student-id/internal/service/experience"
	permsvc "fdfz-student-id/internal/service/perm"
)

// UsersJSON 按调用方权限与目标用户的 visibilities 过滤用户资料，供资料、搜索与关系列表接口复用。
// real_name 采用字段级可见性：他人资料需 real_name.allowed 权限，再按 public/friends/private 判定是否返回。
func UsersJSON(ctx context.Context, claims *model.RegisteredTokenClaims, targetUsers ...*model.User) ([]gin.H, *errs.Error) {
	if claims == nil {
		return nil, errs.InvalidTokenError().AppendDetails("令牌格式错误").Seal()
	}

	// 读取调用方对「自己」与「他人」的资料字段权限
	selfBasic := permsvc.HasPermission(claims, permsvc.PermUserProfileReadBasic)
	selfIdentity := permsvc.HasPermission(claims, permsvc.PermUserProfileReadIdentity)
	selfRealName := permsvc.HasPermission(claims, permsvc.PermUserProfileReadRealName)
	selfAbout := permsvc.HasPermission(claims, permsvc.PermUserProfileReadAbout)
	selfVisibilities := permsvc.HasPermission(claims, permsvc.PermUserProfileReadVisibilities)

	otherBasic := permsvc.HasPermission(claims, permsvc.PermUsersProfileReadBasic)
	otherIdentity := permsvc.HasPermission(claims, permsvc.PermUsersProfileReadIdentity)
	otherRealName := permsvc.HasPermission(claims, permsvc.PermUsersProfileReadRealName)
	otherRealNameAllowed := permsvc.HasPermission(claims, permsvc.PermUsersProfileReadRealNameAllowed)
	otherAbout := permsvc.HasPermission(claims, permsvc.PermUsersProfileReadAbout)
	otherVisibilities := permsvc.HasPermission(claims, permsvc.PermUsersProfileReadVisibilities)

	isAdmin := authz.HasUsersNamespacePerm(claims)

	// 逐用户判定可读字段并组装响应；即使无任何字段可读也会返回 id
	results := make([]gin.H, 0, len(targetUsers))
	for _, targetUser := range targetUsers {
		// 已注销用户仅向非管理员返回最小化标识。
		if targetUser.DeletedAt.Valid && !isAdmin {
			results = append(results, gin.H{
				"username": targetUser.Username,
				"deleted":  true,
			})
			continue
		}

		isSelf := claims.UserID == targetUser.ID

		var basic, identity, realName, about, visibilities bool
		if isSelf {
			// 管理自己时 self.* 与 users.* 权限取并集，管理员通常只被授予 users.*。
			basic = selfBasic || otherBasic
			identity = selfIdentity || otherIdentity
			realName = selfRealName || otherRealName || otherRealNameAllowed
			about = selfAbout || otherAbout
			visibilities = selfVisibilities || otherVisibilities
		} else {
			basic, identity, about, visibilities = otherBasic, otherIdentity, otherAbout, otherVisibilities
			if otherRealName {
				realName = true
			} else if !otherRealNameAllowed {
				realName = false
			} else {
				visible, err := authz.CanViewVisibility(ctx, claims.UserID, targetUser.ID, targetUser.Visibilities.RealName)
				if err != nil {
					return nil, err
				}
				realName = visible
			}
		}

		res := gin.H{"id": targetUser.ID}
		if basic {
			res["username"] = targetUser.Username
			res["nickname"] = targetUser.Nickname
			res["deleted"] = targetUser.DeletedAt.Valid
		}
		if identity {
			res["type"] = targetUser.Type
			res["school"] = targetUser.School
			res["student_num"] = targetUser.StudentNum
		}
		if realName {
			res["real_name"] = targetUser.RealName
		}
		if about {
			res["signature"] = targetUser.Signature
			res["bio"] = targetUser.Bio
		}
		if visibilities {
			res["visibilities"] = targetUser.Visibilities
		}
		if isAdmin {
			res["password_reset_required"] = targetUser.PasswordResetRequired
		}
		results = append(results, res)
	}

	attachExperience(ctx, claims, targetUsers, results)
	return results, nil
}

// attachExperience 在用户 DTO 上附加等级与经验；无权限或查询失败时静默省略。
func attachExperience(
	ctx context.Context,
	claims *model.RegisteredTokenClaims,
	targetUsers []*model.User,
	results []gin.H,
) {
	ids := make([]int64, 0, len(targetUsers))
	allowed := make(map[int64]struct{}, len(targetUsers))
	for _, targetUser := range targetUsers {
		if targetUser == nil || targetUser.DeletedAt.Valid {
			continue
		}
		var canRead bool
		if targetUser.ID == claims.UserID {
			canRead = permsvc.HasPermission(claims, permsvc.PermUserExperienceAmountRead)
		} else {
			canRead = permsvc.HasPermission(claims, permsvc.PermUsersExperienceAmountRead)
		}
		if !canRead {
			continue
		}
		allowed[targetUser.ID] = struct{}{}
		ids = append(ids, targetUser.ID)
	}
	if len(ids) == 0 {
		return
	}

	levels, err := experiencesvc.GetMany(ctx, ids)
	if err != nil {
		slog.Warn("Failed to attach experience to user response", "error", err.Info)
		return
	}
	for index, targetUser := range targetUsers {
		if targetUser == nil || index >= len(results) {
			continue
		}
		if _, ok := allowed[targetUser.ID]; !ok {
			continue
		}
		level, ok := levels[targetUser.ID]
		if !ok {
			continue
		}
		results[index]["experience"] = level.Experience
		results[index]["level"] = level.Level
	}
}

// BanJSON 把用户封禁记录转换为登录响应中的封禁信息。
func BanJSON(ban *model.UserBan) gin.H {
	if ban == nil {
		return gin.H{"banned": false}
	}
	return gin.H{
		"banned":   true,
		"reason":   ban.Reason,
		"end_time": ban.EndTime,
	}
}
