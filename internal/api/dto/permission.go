package dto

import (
	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/model"
	permsvc "fdfz-student-id/internal/service/perm"
	userpermsvc "fdfz-student-id/internal/service/userperm"
)

// DefJSON 渲染一条权限定义。
func DefJSON(def *model.PermissionDef, namespace string) gin.H {
	return gin.H{
		"id":          def.ID,
		"app_id":      def.AppID,
		"namespace":   namespace,
		"permission":  permsvc.Render(namespace, def.Value),
		"value":       def.Value,
		"description": def.Description,
		"requestable": def.Requestable,
		"created_by":  def.CreatedBy,
		"created_at":  def.CreatedAt,
		"updated_at":  def.UpdatedAt,
	}
}

func DefsJSON(defs []*model.PermissionDef, namespace string) []gin.H {
	data := make([]gin.H, 0, len(defs))
	for _, def := range defs {
		data = append(data, DefJSON(def, namespace))
	}
	return data
}

// ImplicationJSON 渲染一条权限继承边及其授权记录。
func ImplicationJSON(implication *userpermsvc.PermissionImplication, namespace string) gin.H {
	return gin.H{
		"permission": DefJSON(implication.Permission, namespace),
		"grant": gin.H{
			"granted_by_user_id": implication.Grant.GrantedByUserID,
			"valid_from":         implication.Grant.ValidFrom,
			"valid_until":        implication.Grant.ValidUntil,
			"note":               implication.Grant.Note,
			"created_at":         implication.Grant.CreatedAt,
			"updated_at":         implication.Grant.UpdatedAt,
		},
	}
}

func ImplicationsJSON(implications []*userpermsvc.PermissionImplication, namespace string) []gin.H {
	data := make([]gin.H, 0, len(implications))
	for _, implication := range implications {
		data = append(data, ImplicationJSON(implication, namespace))
	}
	return data
}

// GroupJSON 渲染用户组。
func GroupJSON(role *model.Role) gin.H {
	return gin.H{
		"id":         role.ID,
		"app_id":     role.AppID,
		"name":       role.Name,
		"note":       role.Note,
		"public":     role.Public,
		"system":     role.System,
		"created_at": role.CreatedAt,
		"updated_at": role.UpdatedAt,
	}
}

func GroupSearchJSON(role *model.Role, namespace string) gin.H {
	data := GroupJSON(role)
	data["app_namespace"] = namespace
	return data
}

func RolePermissionJSON(grant *model.RolePermission) gin.H {
	return gin.H{
		"permission":         grant.Permission,
		"granted_by_user_id": grant.GrantedByUserID,
		"valid_from":         grant.ValidFrom,
		"valid_until":        grant.ValidUntil,
		"note":               grant.Note,
		"created_at":         grant.CreatedAt,
		"updated_at":         grant.UpdatedAt,
	}
}

func GroupUserJSON(member *userpermsvc.RoleUser) gin.H {
	return gin.H{
		"user_id":     member.UserID,
		"username":    member.Username,
		"nickname":    member.Nickname,
		"deleted":     member.Deleted,
		"granted_by":  member.GrantedBy,
		"valid_from":  member.ValidFrom,
		"valid_until": member.ValidUntil,
		"created_at":  member.CreatedAt,
	}
}

func GroupUsersJSON(users []*userpermsvc.RoleUser) []gin.H {
	data := make([]gin.H, 0, len(users))
	for _, member := range users {
		data = append(data, GroupUserJSON(member))
	}
	return data
}

func GrantJSON(grant *model.UserPermissionGrant) gin.H {
	return gin.H{
		"id":                 grant.ID,
		"user_id":            grant.UserID,
		"permission":         grant.Permission,
		"granted_by_user_id": grant.GrantedByUserID,
		"granted_by_app_id":  grant.GrantedByAppID,
		"valid_from":         grant.ValidFrom,
		"valid_until":        grant.ValidUntil,
		"note":               grant.Note,
		"created_at":         grant.CreatedAt,
		"updated_at":         grant.UpdatedAt,
	}
}

func GrantsJSON(grants []*model.UserPermissionGrant) []gin.H {
	data := make([]gin.H, 0, len(grants))
	for _, grant := range grants {
		data = append(data, GrantJSON(grant))
	}
	return data
}
