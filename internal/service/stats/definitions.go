package stats

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	"fdfz-student-id/internal/platform/db"
)

// definitionColumns 是 stat_definitions 的查询列清单；顺序必须与 scanDefinition 的 Scan 参数一致。
const definitionColumns = `
id, app_id, key, name, description, icon, unit, value_type, decimals, sort_order,
default_visibility, user_configurable, allow_pin, status, created_by,
created_at, updated_at, deleted_at
`

// scanDefinition 扫描一行 stat_definitions；记录不存在时返回 (nil, nil)。
func scanDefinition(row pgx.Row, item string) (*model.StatDefinition, *errs.Error) {
	var d model.StatDefinition
	err := row.Scan(
		&d.ID, &d.AppID, &d.Key, &d.Name, &d.Description, &d.Icon, &d.Unit,
		&d.ValueType, &d.Decimals, &d.SortOrder, &d.DefaultVisibility,
		&d.UserConfigurable, &d.AllowPin, &d.Status, &d.CreatedBy,
		&d.CreatedAt, &d.UpdatedAt, &d.DeletedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, errs.CreatePGError(err, item, "Failed to scan stat definition")
	}
	return &d, nil
}

func collectDefinitions(rows pgx.Rows, item string) ([]*model.StatDefinition, *errs.Error) {
	defer rows.Close()

	definitions := make([]*model.StatDefinition, 0)
	for rows.Next() {
		d, err := scanDefinition(rows, item)
		if err != nil {
			return nil, err
		}
		definitions = append(definitions, d)
	}
	if err := rows.Err(); err != nil {
		return nil, errs.CreatePGError(err, item, "Failed to iterate stat definitions")
	}
	return definitions, nil
}

const listDefinitionsSQL = `
SELECT ` + definitionColumns + `
FROM stat_definitions
WHERE app_id = $1 AND deleted_at IS NULL
ORDER BY sort_order, id
`

// ListDefinitions 返回应用的全部统计定义（含已归档，不含已删除）。
func ListDefinitions(ctx context.Context, appID int64) ([]*model.StatDefinition, *errs.Error) {
	rows, err := db.R.Query(ctx, listDefinitionsSQL, appID)
	if err != nil {
		return nil, errs.CreatePGError(err, "统计项", "Failed to list stat definitions")
	}
	return collectDefinitions(rows, "统计项")
}

const getDefinitionSQL = `
SELECT ` + definitionColumns + `
FROM stat_definitions
WHERE id = $1 AND app_id = $2 AND deleted_at IS NULL
`

// GetDefinition 按 (app_id, id) 返回未删除的统计定义；不存在时返回 (nil, nil)。
func GetDefinition(ctx context.Context, appID, definitionID int64) (*model.StatDefinition, *errs.Error) {
	return scanDefinition(db.R.QueryRow(ctx, getDefinitionSQL, definitionID, appID), "统计项")
}

const lockStatDefinitionsSQL = `SELECT pg_advisory_xact_lock(hashtextextended('stat_definitions:' || $1::bigint::text, 0))`

const countDefinitionsSQL = `
SELECT count(*) FROM stat_definitions WHERE app_id = $1 AND deleted_at IS NULL
`

const nextDefinitionSortOrderSQL = `
SELECT COALESCE(max(sort_order), -1) + 1
FROM stat_definitions
WHERE app_id = $1 AND deleted_at IS NULL
`

const definitionKeyExistsSQL = `
SELECT EXISTS (
    SELECT 1 FROM stat_definitions
    WHERE app_id = $1 AND lower(key) = lower($2) AND deleted_at IS NULL
)
`

const insertDefinitionSQL = `
INSERT INTO stat_definitions (
    app_id, key, name, description, icon, unit, value_type, decimals,
    sort_order, default_visibility, user_configurable, allow_pin, status, created_by
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
RETURNING ` + definitionColumns

// CreateDefinition 创建统计定义；同一应用的创建与排序在事务级 advisory lock 内串行化。
func CreateDefinition(ctx context.Context, d *model.StatDefinition) (*model.StatDefinition, *errs.Error) {
	if d == nil {
		return nil, errs.BadRequestError().AppendDetails("未提供参数")
	}

	tx, e := db.R.Begin(ctx)
	if e != nil {
		return nil, errs.CreatePGError(e, "统计项", "Failed to begin transaction")
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	if _, e := tx.Exec(ctx, lockStatDefinitionsSQL, d.AppID); e != nil {
		return nil, errs.CreatePGError(e, "统计项", "Failed to lock stat definitions")
	}

	var count int
	if e := tx.QueryRow(ctx, countDefinitionsSQL, d.AppID).Scan(&count); e != nil {
		return nil, errs.CreatePGError(e, "统计项", "Failed to count stat definitions")
	}
	if count >= MaxDefinitionsPerApp {
		return nil, errs.BadRequestError().AppendDetails("单个应用最多定义 200 个统计项")
	}

	var exists bool
	if e := tx.QueryRow(ctx, definitionKeyExistsSQL, d.AppID, d.Key).Scan(&exists); e != nil {
		return nil, errs.CreatePGError(e, "统计项", "Failed to check stat definition key")
	}
	if exists {
		return nil, errs.ConflictError().AppendDetails("统计项 key 已存在")
	}

	var sortOrder int32
	if e := tx.QueryRow(ctx, nextDefinitionSortOrderSQL, d.AppID).Scan(&sortOrder); e != nil {
		return nil, errs.CreatePGError(e, "统计项", "Failed to allocate stat definition order")
	}
	d.SortOrder = sortOrder

	created, err := scanDefinition(tx.QueryRow(ctx, insertDefinitionSQL,
		d.AppID, d.Key, d.Name, d.Description, d.Icon, d.Unit, d.ValueType, d.Decimals,
		d.SortOrder, d.DefaultVisibility, d.UserConfigurable, d.AllowPin, d.Status, d.CreatedBy,
	), "统计项")
	if err != nil {
		return nil, err
	}

	if e := tx.Commit(ctx); e != nil {
		return nil, errs.CreatePGError(e, "统计项", "Failed to commit transaction")
	}
	return created, nil
}

const getDefinitionForUpdateSQL = `
SELECT ` + definitionColumns + `
FROM stat_definitions
WHERE id = $1 AND app_id = $2 AND deleted_at IS NULL
FOR UPDATE
`

const definitionHasValuesSQL = `
SELECT EXISTS (SELECT 1 FROM stat_values WHERE definition_id = $1)
`

const updateDefinitionSQL = `
UPDATE stat_definitions
SET name = $3,
    description = $4,
    icon = $5,
    unit = $6,
    value_type = $7,
    decimals = $8,
    sort_order = $9,
    default_visibility = $10,
    user_configurable = $11,
    allow_pin = $12,
    status = $13
WHERE id = $1 AND app_id = $2 AND deleted_at IS NULL
RETURNING ` + definitionColumns

const clearDefinitionVisibilitySQL = `
UPDATE user_stat_settings
SET visibility = NULL
WHERE definition_id = $1 AND visibility IS NOT NULL
`

const clearDefinitionPinsSQL = `
UPDATE user_stat_settings
SET pinned = FALSE,
    pin_position = NULL
WHERE definition_id = $1 AND pinned
`

// UpdateDefinition 修改统计定义；value_type 在已有统计数据后不可修改。
// user_configurable 关闭时清除用户的可见性覆盖；allow_pin 关闭时清除已有置顶。
func UpdateDefinition(
	ctx context.Context,
	appID, definitionID int64,
	update DefinitionUpdate,
) (*model.StatDefinition, *errs.Error) {
	tx, e := db.R.Begin(ctx)
	if e != nil {
		return nil, errs.CreatePGError(e, "统计项", "Failed to begin transaction")
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	current, err := scanDefinition(tx.QueryRow(ctx, getDefinitionForUpdateSQL, definitionID, appID), "统计项")
	if err != nil {
		return nil, err
	}
	if current == nil {
		return nil, errs.NotFoundError().AppendDetails("统计项不存在")
	}

	if update.Name != nil {
		current.Name = *update.Name
	}
	if update.Description != nil {
		current.Description = *update.Description
	}
	if update.Icon != nil {
		current.Icon = *update.Icon
	}
	if update.Unit != nil {
		current.Unit = *update.Unit
	}
	if update.Decimals != nil {
		current.Decimals = *update.Decimals
	}
	if update.SortOrder != nil {
		if *update.SortOrder < 0 {
			return nil, errs.BadRequestError().AppendDetails("排序值不能为负数")
		}
		current.SortOrder = *update.SortOrder
	}
	if update.DefaultVisibility != nil {
		current.DefaultVisibility = *update.DefaultVisibility
	}
	if update.UserConfigurable != nil {
		current.UserConfigurable = *update.UserConfigurable
	}
	if update.AllowPin != nil {
		current.AllowPin = *update.AllowPin
	}
	if update.Status != nil {
		current.Status = *update.Status
	}
	if update.ValueType != nil && *update.ValueType != current.ValueType {
		var hasValues bool
		if e := tx.QueryRow(ctx, definitionHasValuesSQL, definitionID).Scan(&hasValues); e != nil {
			return nil, errs.CreatePGError(e, "统计项", "Failed to check stat values")
		}
		if hasValues {
			return nil, errs.BadRequestError().AppendDetails("已有统计数据，不能修改数值类型")
		}
		current.ValueType = *update.ValueType
	}

	updated, err := scanDefinition(tx.QueryRow(ctx, updateDefinitionSQL,
		current.ID, current.AppID, current.Name, current.Description, current.Icon, current.Unit,
		current.ValueType, current.Decimals, current.SortOrder, current.DefaultVisibility,
		current.UserConfigurable, current.AllowPin, current.Status,
	), "统计项")
	if err != nil {
		return nil, err
	}

	if !updated.UserConfigurable {
		if _, e := tx.Exec(ctx, clearDefinitionVisibilitySQL, definitionID); e != nil {
			return nil, errs.CreatePGError(e, "统计项", "Failed to clear stat visibility settings")
		}
	}
	if !updated.AllowPin {
		if _, e := tx.Exec(ctx, clearDefinitionPinsSQL, definitionID); e != nil {
			return nil, errs.CreatePGError(e, "统计项", "Failed to clear stat pins")
		}
	}

	if e := tx.Commit(ctx); e != nil {
		return nil, errs.CreatePGError(e, "统计项", "Failed to commit transaction")
	}
	return updated, nil
}

const getDefinitionKeyForUpdateSQL = `
SELECT key FROM stat_definitions
WHERE id = $1 AND app_id = $2 AND deleted_at IS NULL
FOR UPDATE
`

const softDeleteDefinitionSQL = `
UPDATE stat_definitions SET deleted_at = now()
WHERE id = $1 AND app_id = $2 AND deleted_at IS NULL
`

const deleteDefinitionSettingsSQL = `
DELETE FROM user_stat_settings WHERE definition_id = $1
`

// DeleteDefinition 软删除统计定义，并清除该定义的全部用户展示设置；统计值保留但不展示、不可写入。
func DeleteDefinition(ctx context.Context, appID, definitionID int64, confirmKey string) *errs.Error {
	tx, err := db.R.Begin(ctx)
	if err != nil {
		return errs.CreatePGError(err, "统计项", "Failed to begin transaction")
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	var key string
	if err := tx.QueryRow(ctx, getDefinitionKeyForUpdateSQL, definitionID, appID).Scan(&key); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errs.NotFoundError().AppendDetails("统计项不存在")
		}
		return errs.CreatePGError(err, "统计项", "Failed to load stat definition key")
	}
	if confirmKey == "" {
		return errs.BadRequestError().AppendDetails("缺少确认 key")
	}
	if confirmKey != key {
		return errs.BadRequestError().AppendDetails("确认 key 与统计项不匹配")
	}

	if _, err := tx.Exec(ctx, softDeleteDefinitionSQL, definitionID, appID); err != nil {
		return errs.CreatePGError(err, "统计项", "Failed to delete stat definition")
	}
	if _, err := tx.Exec(ctx, deleteDefinitionSettingsSQL, definitionID); err != nil {
		return errs.CreatePGError(err, "统计项", "Failed to delete stat definition settings")
	}

	if err := tx.Commit(ctx); err != nil {
		return errs.CreatePGError(err, "统计项", "Failed to commit transaction")
	}
	return nil
}

const listDefinitionIDsSQL = `
SELECT id FROM stat_definitions
WHERE app_id = $1 AND deleted_at IS NULL
ORDER BY sort_order, id
`

const updateDefinitionOrderSQL = `
UPDATE stat_definitions d
SET sort_order = u.position
FROM unnest($2::bigint[], $3::integer[]) AS u(id, position)
WHERE d.id = u.id AND d.app_id = $1 AND d.deleted_at IS NULL
`

// ReorderDefinitions 按给定顺序重排应用的全部统计项；必须提交当前完整列表。
func ReorderDefinitions(ctx context.Context, appID int64, definitionIDs []int64) *errs.Error {
	tx, err := db.R.Begin(ctx)
	if err != nil {
		return errs.CreatePGError(err, "统计项", "Failed to begin transaction")
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	if _, err := tx.Exec(ctx, lockStatDefinitionsSQL, appID); err != nil {
		return errs.CreatePGError(err, "统计项", "Failed to lock stat definitions")
	}

	rows, err := tx.Query(ctx, listDefinitionIDsSQL, appID)
	if err != nil {
		return errs.CreatePGError(err, "统计项", "Failed to list stat definition ids")
	}
	current := make(map[int64]struct{})
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return errs.CreatePGError(err, "统计项", "Failed to scan stat definition id")
		}
		current[id] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return errs.CreatePGError(err, "统计项", "Failed to iterate stat definition ids")
	}
	rows.Close()

	if len(definitionIDs) != len(current) || len(definitionIDs) == 0 {
		return errs.ConflictError().AppendDetails("统计项列表已变化，请刷新后重试")
	}
	seen := make(map[int64]struct{}, len(definitionIDs))
	ids := make([]int64, 0, len(definitionIDs))
	positions := make([]int32, 0, len(definitionIDs))
	for index, id := range definitionIDs {
		if _, exists := current[id]; !exists {
			return errs.ConflictError().AppendDetails("统计项列表已变化，请刷新后重试")
		}
		if _, duplicate := seen[id]; duplicate {
			return errs.BadRequestError().AppendDetails("统计项列表包含重复项")
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
		positions = append(positions, int32(index))
	}

	if _, err := tx.Exec(ctx, updateDefinitionOrderSQL, appID, ids, positions); err != nil {
		return errs.CreatePGError(err, "统计项", "Failed to update stat definition order")
	}
	if err := tx.Commit(ctx); err != nil {
		return errs.CreatePGError(err, "统计项", "Failed to commit transaction")
	}
	return nil
}
