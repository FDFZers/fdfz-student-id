package stats

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/guregu/null/v6"
	"github.com/jackc/pgx/v5"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	"fdfz-student-id/internal/platform/db"
	appsvc "fdfz-student-id/internal/service/app"
	permsvc "fdfz-student-id/internal/service/perm"
)

// EnsureWriteConsent 判断应用能否写入指定用户的统计数据。
// 核心应用直接放行；其它应用要求用户当前授权有效且勾选了 allow_stats。
func EnsureWriteConsent(ctx context.Context, app *model.OAuthApp, userID int64) *errs.Error {
	if app == nil {
		return errs.InvalidTokenError().AppendDetails("客户端认证失败").Seal()
	}
	if app.Namespace == appsvc.CoreNamespace {
		return nil
	}

	var allowed bool
	err := db.R.QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1
    FROM oauth_authorizations a
    JOIN users u ON u.id = a.user_id
    WHERE a.user_id = $1
      AND a.app_id = $2
      AND a.status = 'active'
      AND a.allow_stats
      AND u.deleted_at IS NULL
)`, userID, app.ID).Scan(&allowed)
	if err != nil {
		return errs.CreatePGError(err, "统计数据", "Failed to check app stats consent")
	}
	if !allowed {
		return errs.ForbiddenError().AppendDetails("用户未允许该应用更新统计数据").Seal()
	}
	return nil
}

const (
	writeRateLimitPerApp  = 600 // 每应用每分钟写入请求上限
	writeRateLimitPerUser = 60  // 每应用每用户每分钟写入请求上限
)

// TryAcquireWriteRateLimit 对应用写入做固定窗口限流，超限返回 429。
// 计数键按分钟分桶，TTL 2 分钟，避免 Redis 键长期堆积。
func TryAcquireWriteRateLimit(ctx context.Context, appID, userID int64) *errs.Error {
	minute := time.Now().Unix() / 60
	checks := []struct {
		key   string
		limit int64
	}{
		{
			key:   fmt.Sprintf("student_id:stats:rate:app:%d:%d", appID, minute),
			limit: writeRateLimitPerApp,
		},
		{
			key:   fmt.Sprintf("student_id:stats:rate:app:%d:user:%d:%d", appID, userID, minute),
			limit: writeRateLimitPerUser,
		},
	}

	for _, check := range checks {
		count, err := db.R.Incr(ctx, check.key).Result()
		if err != nil {
			return errs.CreateAndLogInternalError(err, "Failed to acquire stats rate limit").AppendDetails("Redis 错误")
		}
		if count == 1 {
			if err := db.R.Expire(ctx, check.key, 2*time.Minute).Err(); err != nil {
				return errs.CreateAndLogInternalError(err, "Failed to expire stats rate limit").AppendDetails("Redis 错误")
			}
		}
		if count > check.limit {
			return errs.RateLimitExceededError().AppendDetails("请求过于频繁，请稍后再试").Seal()
		}
	}
	return nil
}

const lockUserForStatsSQL = `
SELECT 1 FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE
`

func lockUserForStats(ctx context.Context, tx pgx.Tx, userID int64) *errs.Error {
	var one int
	if err := tx.QueryRow(ctx, lockUserForStatsSQL, userID).Scan(&one); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errs.NotFoundError().AppendDetails("用户不存在")
		}
		return errs.CreatePGError(err, "统计数据", "Failed to lock user for stats")
	}
	return nil
}

const listDefinitionsForWriteSQL = `
SELECT id, key, value_type, decimals
FROM stat_definitions
WHERE app_id = $1 AND key = ANY($2) AND status = 'active' AND deleted_at IS NULL
FOR SHARE
`

const listValuesForWriteSQL = `
SELECT definition_id, value::float8
FROM stat_values
WHERE user_id = $1 AND definition_id = ANY($2)
`

const upsertValuesSQL = `
INSERT INTO stat_values (user_id, definition_id, value, updated_by_app_id)
SELECT $1, u.definition_id, u.value::numeric, $2
FROM unnest($3::bigint[], $4::text[]) AS u(definition_id, value)
ON CONFLICT (user_id, definition_id) DO UPDATE
SET value = EXCLUDED.value,
    updated_by_app_id = EXCLUDED.updated_by_app_id
RETURNING definition_id, value::float8, updated_at
`

// WriteValues 在一个事务内批量写入某用户的统计值；set 覆盖、increment 累加。
// 写入前锁定用户行，保证同一用户的并发写入串行化；定义行加 SHARE 锁避免与归档/删除并发。
func WriteValues(
	ctx context.Context,
	app *model.OAuthApp,
	userID int64,
	inputs []ValueInput,
) ([]*ValueResult, *errs.Error) {
	if app == nil {
		return nil, errs.InvalidTokenError().AppendDetails("客户端认证失败").Seal()
	}
	if len(inputs) == 0 {
		return nil, errs.BadRequestError().AppendDetails("没有需要更新的统计项")
	}
	if len(inputs) > MaxValuesPerRequest {
		return nil, errs.BadRequestError().AppendDetails("单次最多更新 50 个统计项")
	}

	keys := make([]string, 0, len(inputs))
	seenKeys := make(map[string]struct{}, len(inputs))
	for _, input := range inputs {
		key := strings.TrimSpace(input.Key)
		if key == "" {
			return nil, errs.BadRequestError().AppendDetails("统计项 key 不能为空")
		}
		if _, duplicate := seenKeys[key]; duplicate {
			return nil, errs.BadRequestError().AppendDetails("统计项 key 不能重复")
		}
		seenKeys[key] = struct{}{}
		keys = append(keys, key)
	}

	tx, err := db.R.Begin(ctx)
	if err != nil {
		return nil, errs.CreatePGError(err, "统计数据", "Failed to begin transaction")
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	if err := lockUserForStats(ctx, tx, userID); err != nil {
		return nil, err
	}

	type definitionInfo struct {
		ID        int64
		Key       string
		ValueType model.StatValueType
	}

	definitions := make(map[string]*definitionInfo, len(keys))
	rows, err := tx.Query(ctx, listDefinitionsForWriteSQL, app.ID, keys)
	if err != nil {
		return nil, errs.CreatePGError(err, "统计数据", "Failed to query stat definitions")
	}
	for rows.Next() {
		var (
			id        int64
			key       string
			valueType model.StatValueType
			decimals  int16
		)
		if err := rows.Scan(&id, &key, &valueType, &decimals); err != nil {
			rows.Close()
			return nil, errs.CreatePGError(err, "统计数据", "Failed to scan stat definition")
		}
		definitions[key] = &definitionInfo{ID: id, Key: key, ValueType: valueType}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, errs.CreatePGError(err, "统计数据", "Failed to iterate stat definitions")
	}
	rows.Close()

	missing := make([]string, 0)
	for _, key := range keys {
		if _, ok := definitions[key]; !ok {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		return nil, errs.BadRequestError().AppendDetails("统计项不存在：" + strings.Join(missing, ", "))
	}

	definitionIDs := make([]int64, 0, len(definitions))
	for _, definition := range definitions {
		definitionIDs = append(definitionIDs, definition.ID)
	}

	currentValues := make(map[int64]float64, len(definitionIDs))
	rows, err = tx.Query(ctx, listValuesForWriteSQL, userID, definitionIDs)
	if err != nil {
		return nil, errs.CreatePGError(err, "统计数据", "Failed to query current stat values")
	}
	for rows.Next() {
		var (
			definitionID int64
			value        float64
		)
		if err := rows.Scan(&definitionID, &value); err != nil {
			rows.Close()
			return nil, errs.CreatePGError(err, "统计数据", "Failed to scan current stat value")
		}
		currentValues[definitionID] = value
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, errs.CreatePGError(err, "统计数据", "Failed to iterate current stat values")
	}
	rows.Close()

	finalValues := make(map[int64]float64, len(inputs))
	ids := make([]int64, 0, len(inputs))
	values := make([]string, 0, len(inputs))
	for _, input := range inputs {
		key := strings.TrimSpace(input.Key)
		definition := definitions[key]
		previous := currentValues[definition.ID]

		op := strings.ToLower(strings.TrimSpace(input.Op))
		if op == "" {
			op = "set"
		}
		var next float64
		switch op {
		case "set":
			next = input.Value
		case "increment":
			next = previous + input.Value
		default:
			return nil, errs.BadRequestError().AppendDetails("统计值操作类型错误")
		}

		if err := validateTypedValue(definition.ValueType, next); err != nil {
			return nil, err
		}
		next = roundNumeric(next)

		finalValues[definition.ID] = next
		ids = append(ids, definition.ID)
		values = append(values, strconv.FormatFloat(next, 'f', 6, 64))
	}

	type writeResult struct {
		Value     float64
		UpdatedAt time.Time
	}
	results := make(map[int64]writeResult, len(ids))

	rows, err = tx.Query(ctx, upsertValuesSQL, userID, app.ID, ids, values)
	if err != nil {
		return nil, errs.CreatePGError(err, "统计数据", "Failed to upsert stat values")
	}
	for rows.Next() {
		var (
			definitionID int64
			value        float64
			updatedAt    time.Time
		)
		if err := rows.Scan(&definitionID, &value, &updatedAt); err != nil {
			rows.Close()
			return nil, errs.CreatePGError(err, "统计数据", "Failed to scan written stat value")
		}
		results[definitionID] = writeResult{Value: value, UpdatedAt: updatedAt}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, errs.CreatePGError(err, "统计数据", "Failed to iterate written stat values")
	}
	rows.Close()

	if err := tx.Commit(ctx); err != nil {
		return nil, errs.CreatePGError(err, "统计数据", "Failed to commit transaction")
	}

	output := make([]*ValueResult, 0, len(inputs))
	for _, input := range inputs {
		key := strings.TrimSpace(input.Key)
		definition := definitions[key]
		result, ok := results[definition.ID]
		if !ok {
			result = writeResult{Value: finalValues[definition.ID]}
		}
		output = append(output, &ValueResult{
			DefinitionID:  definition.ID,
			Key:           definition.Key,
			Value:         result.Value,
			PreviousValue: currentValues[definition.ID],
			UpdatedAt:     result.UpdatedAt,
		})
	}
	return output, nil
}

const deleteValuesByKeysSQL = `
DELETE FROM stat_values v
USING stat_definitions d
WHERE v.definition_id = d.id
  AND v.user_id = $1
  AND d.app_id = $2
  AND d.deleted_at IS NULL
  AND d.key = ANY($3)
`

const deleteAllAppValuesSQL = `
DELETE FROM stat_values v
USING stat_definitions d
WHERE v.definition_id = d.id
  AND v.user_id = $1
  AND d.app_id = $2
  AND d.deleted_at IS NULL
`

// ClearValues 清除应用为该用户写入的统计值；keys 为空时清除该应用的全部值。
// 只删除 stat_values，保留用户可见性/置顶设置，应用重新写入后偏好仍然有效。
func ClearValues(ctx context.Context, app *model.OAuthApp, userID int64, keys []string) (int64, *errs.Error) {
	if app == nil {
		return 0, errs.InvalidTokenError().AppendDetails("客户端认证失败").Seal()
	}
	if len(keys) > MaxKeysPerClear {
		return 0, errs.BadRequestError().AppendDetails("单次最多清除 200 个统计项")
	}

	normalized := make([]string, 0, len(keys))
	for _, key := range keys {
		key = strings.TrimSpace(key)
		if key == "" {
			return 0, errs.BadRequestError().AppendDetails("统计项 key 不能为空")
		}
		normalized = append(normalized, key)
	}

	tx, err := db.R.Begin(ctx)
	if err != nil {
		return 0, errs.CreatePGError(err, "统计数据", "Failed to begin transaction")
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	if err := lockUserForStats(ctx, tx, userID); err != nil {
		return 0, err
	}

	var rowsAffected int64
	if len(normalized) > 0 {
		tag, err := tx.Exec(ctx, deleteValuesByKeysSQL, userID, app.ID, normalized)
		if err != nil {
			return 0, errs.CreatePGError(err, "统计数据", "Failed to delete stat values")
		}
		rowsAffected = tag.RowsAffected()
	} else {
		tag, err := tx.Exec(ctx, deleteAllAppValuesSQL, userID, app.ID)
		if err != nil {
			return 0, errs.CreatePGError(err, "统计数据", "Failed to delete stat values")
		}
		rowsAffected = tag.RowsAffected()
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, errs.CreatePGError(err, "统计数据", "Failed to commit transaction")
	}
	return rowsAffected, nil
}

// validateTypedValue 校验统计值的类型约束。
func validateTypedValue(valueType model.StatValueType, value float64) *errs.Error {
	if math.IsNaN(value) || math.IsInf(value, 0) || math.Abs(value) > MaxValue {
		return errs.BadRequestError().AppendDetails("统计值超出允许范围")
	}
	switch valueType {
	case model.StatValueTypeInteger:
		if math.Trunc(value) != value {
			return errs.BadRequestError().AppendDetails("统计值必须为整数")
		}
	case model.StatValueTypeDuration:
		if value < 0 {
			return errs.BadRequestError().AppendDetails("时长不能为负数")
		}
	case model.StatValueTypePercent:
		if value < 0 || value > 100 {
			return errs.BadRequestError().AppendDetails("百分比必须在 0 到 100 之间")
		}
	case model.StatValueTypeDecimal:
	default:
		return errs.BadRequestError().AppendDetails("统计值类型取值错误")
	}
	return nil
}

// roundNumeric 把值按 NUMERIC(30,6) 的精度四舍五入，避免响应与数据库存储不一致。
func roundNumeric(value float64) float64 {
	rounded, err := strconv.ParseFloat(strconv.FormatFloat(value, 'f', 6, 64), 64)
	if err != nil {
		return value
	}
	return rounded
}

// ---------------------------------------------------------------------------
// 管理侧查看原始值
// ---------------------------------------------------------------------------

const valueRowSelect = `
SELECT v.definition_id, d.key, d.name, d.unit, d.value_type, d.decimals, d.status,
       a.id, a.namespace, a.name,
       v.value::float8, v.updated_by_app_id, v.updated_at,
       u.id, u.username, COALESCE(u.nickname, '')
FROM stat_values v
JOIN stat_definitions d ON d.id = v.definition_id AND d.deleted_at IS NULL
JOIN apps a ON a.id = d.app_id AND a.deleted_at IS NULL
JOIN users u ON u.id = v.user_id AND u.deleted_at IS NULL
`

func scanValueRows(rows pgx.Rows, includeUser bool, item string) ([]*ValueRow, *errs.Error) {
	defer rows.Close()

	result := make([]*ValueRow, 0)
	for rows.Next() {
		var (
			row            ValueRow
			appID          int64
			appNamespace   string
			appName        string
			updatedByAppID null.Int64
			userID         int64
			username       string
			nickname       string
		)
		if err := rows.Scan(
			&row.DefinitionID, &row.Key, &row.Name, &row.Unit, &row.ValueType, &row.Decimals, &row.Status,
			&appID, &appNamespace, &appName,
			&row.Value, &updatedByAppID, &row.UpdatedAt,
			&userID, &username, &nickname,
		); err != nil {
			return nil, errs.CreatePGError(err, item, "Failed to scan stat value row")
		}
		row.App = StatApp{
			ID:        appID,
			Namespace: appNamespace,
			Name:      appName,
			IconURL:   appIconURL(appID),
		}
		if updatedByAppID.Valid {
			value := updatedByAppID.Int64
			row.UpdatedByAppID = &value
		}
		if includeUser {
			row.User = &ValueUser{ID: userID, Username: username, Nickname: nickname}
		}
		result = append(result, &row)
	}
	if err := rows.Err(); err != nil {
		return nil, errs.CreatePGError(err, item, "Failed to iterate stat value rows")
	}
	return result, nil
}

// ListUserValues 返回某用户某个应用/统计项的原始值。
// 本人可看自己的全部值；管理员可看全部；普通用户只有作为该统计项所属应用拥有者时才可看。
func ListUserValues(
	ctx context.Context,
	claims *model.RegisteredTokenClaims,
	targetUserID int64,
	appID, definitionID *int64,
	limit, offset int32,
) ([]*ValueRow, int64, *errs.Error) {
	var args []any
	args = append(args, targetUserID)
	where := []string{"v.user_id = $1"}
	next := 2

	isSelf := claims.UserID == targetUserID
	isAdmin := permsvc.HasPermission(claims, permsvc.PermUsersStatsRead)

	var allowed bool
	if isSelf {
		allowed = permsvc.HasPermission(claims, permsvc.PermUserStatsRead)
	} else if isAdmin {
		allowed = true
	} else {
		allowed = permsvc.HasPermission(claims, permsvc.PermUsersStatsReadAllowed)
	}
	if !allowed {
		return nil, 0, errs.PermissionDeniedError().AppendDetails("权限不足", "鉴权失败").Seal()
	}

	ownerFilter := int64(0)
	if !isSelf && !isAdmin {
		ownsApp, err := userOwnsAnyApp(ctx, claims.UserID)
		if err != nil {
			return nil, 0, err
		}
		if !ownsApp {
			return nil, 0, errs.PermissionDeniedError().AppendDetails("权限不足", "鉴权失败").Seal()
		}
		ownerFilter = claims.UserID
	}

	if appID != nil {
		where = append(where, fmt.Sprintf("d.app_id = $%d", next))
		args = append(args, *appID)
		next++
	}
	if definitionID != nil {
		where = append(where, fmt.Sprintf("d.id = $%d", next))
		args = append(args, *definitionID)
		next++
	}
	if ownerFilter > 0 {
		where = append(where, fmt.Sprintf("a.owner_user_id = $%d", next))
		args = append(args, ownerFilter)
		next++
	}

	whereSQL := strings.Join(where, " AND ")
	countSQL := `SELECT count(*) FROM stat_values v
JOIN stat_definitions d ON d.id = v.definition_id AND d.deleted_at IS NULL
JOIN apps a ON a.id = d.app_id AND a.deleted_at IS NULL
JOIN users u ON u.id = v.user_id AND u.deleted_at IS NULL
WHERE ` + whereSQL

	var total int64
	if e := db.R.QueryRow(ctx, countSQL, args...).Scan(&total); e != nil {
		return nil, 0, errs.CreatePGError(e, "统计数据", "Failed to count stat values")
	}

	dataSQL := valueRowSelect + `WHERE ` + whereSQL +
		fmt.Sprintf(` ORDER BY v.updated_at DESC, d.id LIMIT $%d OFFSET $%d`, next, next+1)
	dataArgs := append(append([]any{}, args...), limit, offset)
	rows, e := db.R.Query(ctx, dataSQL, dataArgs...)
	if e != nil {
		return nil, 0, errs.CreatePGError(e, "统计数据", "Failed to list stat values")
	}
	values, err := scanValueRows(rows, true, "统计数据")
	if err != nil {
		return nil, 0, err
	}
	return values, total, nil
}

// ListValues 是管理侧跨用户的原始值列表，支持按应用、统计项、用户与用户名过滤。
// 管理员可不带 app_id 查询全部；应用所有者必须指定自己拥有的 app_id。
func ListValues(
	ctx context.Context,
	claims *model.RegisteredTokenClaims,
	appID, definitionID, userID *int64,
	query string,
	limit, offset int32,
) ([]*ValueRow, int64, *errs.Error) {
	isAdmin := permsvc.HasPermission(claims, permsvc.PermUsersStatsRead)

	var allowed bool
	if isAdmin {
		allowed = true
	} else {
		allowed = permsvc.HasPermission(claims, permsvc.PermUsersStatsReadAllowed)
	}
	if !allowed {
		return nil, 0, errs.PermissionDeniedError().AppendDetails("权限不足", "鉴权失败").Seal()
	}

	if !isAdmin {
		if appID == nil {
			return nil, 0, errs.BadRequestError().AppendDetails("应用所有者查询必须指定 app_id")
		}
		var owns bool
		if e := db.R.QueryRow(ctx, `SELECT EXISTS (
            SELECT 1 FROM apps WHERE id = $1 AND owner_user_id = $2 AND deleted_at IS NULL
        )`, *appID, claims.UserID).Scan(&owns); e != nil {
			return nil, 0, errs.CreatePGError(e, "统计数据", "Failed to check app ownership")
		}
		if !owns {
			return nil, 0, errs.PermissionDeniedError().AppendDetails("权限不足", "鉴权失败").Seal()
		}
	}

	var args []any
	where := []string{"1 = 1"}
	next := 1
	if appID != nil {
		where = append(where, fmt.Sprintf("d.app_id = $%d", next))
		args = append(args, *appID)
		next++
	}
	if definitionID != nil {
		where = append(where, fmt.Sprintf("d.id = $%d", next))
		args = append(args, *definitionID)
		next++
	}
	if userID != nil {
		where = append(where, fmt.Sprintf("v.user_id = $%d", next))
		args = append(args, *userID)
		next++
	}
	if query != "" {
		where = append(where, fmt.Sprintf("(u.username ILIKE $%d OR COALESCE(u.nickname, '') ILIKE $%d)", next, next))
		args = append(args, "%"+query+"%")
		next++
	}

	whereSQL := strings.Join(where, " AND ")
	countSQL := `SELECT count(*) FROM stat_values v
JOIN stat_definitions d ON d.id = v.definition_id AND d.deleted_at IS NULL
JOIN apps a ON a.id = d.app_id AND a.deleted_at IS NULL
JOIN users u ON u.id = v.user_id AND u.deleted_at IS NULL
WHERE ` + whereSQL

	var total int64
	if e := db.R.QueryRow(ctx, countSQL, args...).Scan(&total); e != nil {
		return nil, 0, errs.CreatePGError(e, "统计数据", "Failed to count stat values")
	}

	dataSQL := valueRowSelect + `WHERE ` + whereSQL +
		fmt.Sprintf(` ORDER BY v.updated_at DESC, d.id LIMIT $%d OFFSET $%d`, next, next+1)
	dataArgs := append(append([]any{}, args...), limit, offset)
	rows, e := db.R.Query(ctx, dataSQL, dataArgs...)
	if e != nil {
		return nil, 0, errs.CreatePGError(e, "统计数据", "Failed to list stat values")
	}
	values, err := scanValueRows(rows, true, "统计数据")
	if err != nil {
		return nil, 0, err
	}
	return values, total, nil
}

func userOwnsAnyApp(ctx context.Context, userID int64) (bool, *errs.Error) {
	var owns bool
	if err := db.R.QueryRow(ctx, `SELECT EXISTS (
        SELECT 1 FROM apps WHERE owner_user_id = $1 AND deleted_at IS NULL
    )`, userID).Scan(&owns); err != nil {
		return false, errs.CreatePGError(err, "统计数据", "Failed to check app ownership")
	}
	return owns, nil
}
