package userperm

import (
	"context"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	"fdfz-student-id/internal/platform/db"
	permsvc "fdfz-student-id/internal/service/perm"
)

// PermissionDefInput 是应用全量同步权限定义时的单条输入，权限值不含命名空间。
type PermissionDefInput struct {
	Value       string
	Description string
	Requestable bool
}

// SyncPermissionDefsResult 是应用全量同步权限定义的结果。
type SyncPermissionDefsResult struct {
	Created   int
	Updated   int
	Unchanged int
	Deleted   int
	Defs      []*model.PermissionDef
}

const lockPermissionDefsSQL = `
SELECT pg_advisory_xact_lock(hashtextextended('permission_defs:' || $1::bigint::text, 0))
`

const listPermissionDefsForSyncSQL = `
SELECT id, app_id, value, description, requestable, created_by, created_at, updated_at
FROM permission_defs
WHERE app_id = $1
FOR UPDATE
`

const listAppPermissionDefsSQL = `
SELECT id, app_id, value, description, requestable, created_by, created_at, updated_at
FROM permission_defs
WHERE app_id = $1
ORDER BY value
`

const updatePermissionDefSyncSQL = `
UPDATE permission_defs
SET description = $2, requestable = $3
WHERE id = $1
`

const insertPermissionDefSyncSQL = `
INSERT INTO permission_defs (app_id, value, description, requestable, created_by)
VALUES ($1, $2, $3, $4, NULL)
`

// SyncAppPermissionDefs 把应用的权限定义全量同步为 inputs：
// 新增缺失的权限、更新描述与「可申请」标记、删除请求中不再出现的权限。
// 删除时清理直接授权与 OAuth 授权数组，继承边由外键级联清理；组权限模式保留。
// 同一应用的并发同步由事务级 advisory lock 串行化。
// 调用方必须先完成权限串解析、命名空间与数量校验。
func SyncAppPermissionDefs(
	ctx context.Context,
	appID int64,
	namespace string,
	inputs []PermissionDefInput,
) (*SyncPermissionDefsResult, *errs.Error) {
	if appID <= 0 || namespace == "" {
		return nil, errs.BadRequestError().AppendDetails("应用参数错误")
	}

	desired := make(map[string]PermissionDefInput, len(inputs))
	for _, input := range inputs {
		if input.Value == "" {
			return nil, errs.BadRequestError().AppendDetails("未提供权限值")
		}
		if _, dup := desired[input.Value]; dup {
			return nil, errs.BadRequestError().AppendDetails("权限重复：" + permsvc.Render(namespace, input.Value))
		}
		desired[input.Value] = input
	}

	tx, e := db.R.Begin(ctx)
	if e != nil {
		return nil, errs.CreatePGError(e, "权限定义", "Failed to begin permission defs sync transaction")
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	if _, e := tx.Exec(ctx, lockPermissionDefsSQL, appID); e != nil {
		return nil, errs.CreatePGError(e, "权限定义", "Failed to lock app permission defs")
	}

	rows, e := tx.Query(ctx, listPermissionDefsForSyncSQL, appID)
	if e != nil {
		return nil, errs.CreatePGError(e, "权限定义", "Failed to list permission defs")
	}
	existing, err := collectPermissionDefs(rows, "权限定义")
	if err != nil {
		return nil, err
	}

	result := &SyncPermissionDefsResult{}
	existingValues := make(map[string]struct{}, len(existing))
	for _, def := range existing {
		existingValues[def.Value] = struct{}{}

		input, ok := desired[def.Value]
		if !ok {
			// 删除请求中不再出现的权限，并清理引用它的授权数据。
			full := permsvc.Render(namespace, def.Value)
			if _, e := tx.Exec(ctx, deletePermissionGrantsByValueSQL, full); e != nil {
				return nil, errs.CreatePGError(e, "权限定义", "Failed to delete permission grants")
			}
			if _, e := tx.Exec(ctx, scrubAuthorizationPermissionSQL, full); e != nil {
				return nil, errs.CreatePGError(e, "权限定义", "Failed to scrub oauth authorizations")
			}
			if _, e := tx.Exec(ctx, deletePermissionDefSQL, def.ID); e != nil {
				return nil, errs.CreatePGError(e, "权限定义", "Failed to delete permission def")
			}
			result.Deleted++
			continue
		}

		if def.Description == input.Description && def.Requestable == input.Requestable {
			result.Unchanged++
			continue
		}
		if _, e := tx.Exec(ctx, updatePermissionDefSyncSQL, def.ID, input.Description, input.Requestable); e != nil {
			return nil, errs.CreatePGError(e, "权限定义", "Failed to update permission def")
		}
		result.Updated++
	}

	for _, input := range inputs {
		if _, ok := existingValues[input.Value]; ok {
			continue
		}
		if _, e := tx.Exec(ctx, insertPermissionDefSyncSQL, appID, input.Value, input.Description, input.Requestable); e != nil {
			return nil, errs.CreatePGError(e, "权限定义", "Failed to create permission def")
		}
		result.Created++
	}

	rows, e = tx.Query(ctx, listAppPermissionDefsSQL, appID)
	if e != nil {
		return nil, errs.CreatePGError(e, "权限定义", "Failed to list synced permission defs")
	}
	defs, err := collectPermissionDefs(rows, "权限定义")
	if err != nil {
		return nil, err
	}
	result.Defs = defs

	if e := tx.Commit(ctx); e != nil {
		return nil, errs.CreatePGError(e, "权限定义", "Failed to commit permission defs sync")
	}

	permsvc.NotifyReload()
	return result, nil
}
