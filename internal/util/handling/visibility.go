package handling

import (
	"context"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	usersvc "fdfz-student-id/internal/service/user"
)

// CanViewVisibilityWithRelationship 用已查询到的关注关系判断字段可见性。
// 适用于一次请求已经预取关系、或批量处理同一 viewer/target 的场景。
func CanViewVisibilityWithRelationship(
	viewerID int64,
	targetID int64,
	visibility model.Visibility,
	relationship model.Relationship,
) bool {
	if viewerID == targetID {
		return true
	}
	switch visibility {
	case model.VisibilityPublic:
		return true
	case model.VisibilityFriends:
		return relationship == model.RelationshipFriends
	default:
		return false
	}
}

// CanViewVisibility 按公共可见性规则判断 viewerID 能否查看 targetID 的某个字段。
// 本人始终可见；public 所有人可见；friends 要求互为好友；private 仅本人可见。
// 权限判断由调用方完成，本函数只处理可见性。
func CanViewVisibility(
	ctx context.Context,
	viewerID int64,
	targetID int64,
	visibility model.Visibility,
) (bool, *errs.Error) {
	if viewerID == targetID {
		return true, nil
	}
	if visibility != model.VisibilityFriends {
		return CanViewVisibilityWithRelationship(viewerID, targetID, visibility, model.RelationshipNone), nil
	}

	rel, err := usersvc.GetFollowRelationship(ctx, viewerID, targetID)
	if err != nil {
		return false, err
	}
	return CanViewVisibilityWithRelationship(viewerID, targetID, visibility, rel), nil
}
