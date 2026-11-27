package user

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/guregu/null/v6"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/platform/db"
	"fdfz-student-id/internal/validation"
)

// 用户名修改限制：任意连续 365 天内最多自助修改 2 次；管理员修改不计入配额。
const (
	UsernameChangeWindow = 365 * 24 * time.Hour
	UsernameChangeLimit  = 2
)

// UsernameChangeQuota 是用户在最近 365 天内可用的用户名修改配额。
type UsernameChangeQuota struct {
	Used            int
	Remaining       int
	LastChangedAt   null.Time
	NextAvailableAt null.Time // 配额用尽后本次配额释放的时间
}

// UsernameChangeResult 是一次成功的用户名修改结果。
type UsernameChangeResult struct {
	OldUsername string
	Username    string
	Quota       UsernameChangeQuota
}

// UsernameHistoryEntry 是一个曾用用户名及其停用时间。
type UsernameHistoryEntry struct {
	Username  string    `json:"username"`
	ChangedAt time.Time `json:"changed_at"`
}

// usernameChangeStats 是窗口内的修改次数与首末修改时间。
type usernameChangeStats struct {
	used   int
	oldest null.Time
	latest null.Time
}

// newUsernameChangeQuota 由窗口统计值计算配额；次数用尽时给出最早一笔记录退出窗口的时间。
func newUsernameChangeQuota(stats usernameChangeStats) UsernameChangeQuota {
	quota := UsernameChangeQuota{
		Used:          stats.used,
		LastChangedAt: stats.latest,
	}
	if remaining := UsernameChangeLimit - stats.used; remaining > 0 {
		quota.Remaining = remaining
		return quota
	}
	if stats.oldest.Valid {
		quota.NextAvailableAt = null.TimeFrom(stats.oldest.Time.Add(UsernameChangeWindow))
	}
	return quota
}

const usernameChangeStatsSQL = `
SELECT count(*), min(created_at), max(created_at)
FROM user_username_changes
WHERE user_id = $1 AND created_at > now() - make_interval(secs => $2)
`

func queryUsernameChangeStatsAt(
	ctx context.Context,
	dh db.Handle,
	userID int64,
) (usernameChangeStats, error) {
	var (
		used           int64
		oldest, latest null.Time
	)
	err := dh.QueryRow(ctx, usernameChangeStatsSQL, userID, UsernameChangeWindow.Seconds()).
		Scan(&used, &oldest, &latest)
	return usernameChangeStats{used: int(used), oldest: oldest, latest: latest}, err
}

// GetUsernameChangeQuota 查询用户最近 365 天内的用户名修改配额。
func GetUsernameChangeQuota(ctx context.Context, userID int64) (UsernameChangeQuota, *errs.Error) {
	stats, err := queryUsernameChangeStatsAt(ctx, db.R, userID)
	if err != nil {
		return UsernameChangeQuota{}, errs.CreatePGError(err, "用户名修改记录", "Failed to query username change quota")
	}
	return newUsernameChangeQuota(stats), nil
}

const listUsernameChangesSQL = `
SELECT old_username, created_at
FROM user_username_changes
WHERE user_id = $1
ORDER BY created_at DESC, id DESC
`

// newUsernameHistory 从按停用时间倒序的记录中去掉当前用户名并去重，保留每个名称最近一次出现。
func newUsernameHistory(records []UsernameHistoryEntry, currentUsername string) []UsernameHistoryEntry {
	current := NormalizeUsername(currentUsername)
	seen := make(map[string]struct{}, len(records))
	entries := make([]UsernameHistoryEntry, 0, len(records))
	for _, record := range records {
		key := NormalizeUsername(record.Username)
		if key == current {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		entries = append(entries, record)
	}
	return entries
}

// ListPreviousUsernames 返回用户曾使用过的用户名（不含当前用户名），按停用时间倒序。
// 同名用户名多次出现时只保留最近一次；用户名大小写不敏感。
func ListPreviousUsernames(
	ctx context.Context,
	userID int64,
	currentUsername string,
) ([]UsernameHistoryEntry, *errs.Error) {
	rows, err := db.R.Query(ctx, listUsernameChangesSQL, userID)
	if err != nil {
		return nil, errs.CreatePGError(err, "用户名修改记录", "Failed to list username change history")
	}
	defer rows.Close()

	records := make([]UsernameHistoryEntry, 0)
	for rows.Next() {
		var record UsernameHistoryEntry
		if err := rows.Scan(&record.Username, &record.ChangedAt); err != nil {
			return nil, errs.CreatePGError(err, "用户名修改记录", "Failed to scan username change history")
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, errs.CreatePGError(err, "用户名修改记录", "Failed to iterate username change history")
	}
	return newUsernameHistory(records, currentUsername), nil
}

// lockUserUsernameSQL 锁定用户行，使同一用户的并发改名请求串行执行并读到已提交的修改记录。
const lockUserUsernameSQL = `
SELECT username FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE
`

// usernameTakenByOtherSQL 检查目标用户名是否被其他现存用户或待审核的注册申请占用。
const usernameTakenByOtherSQL = `
SELECT EXISTS (
    SELECT 1 FROM users
    WHERE lower(username) = lower($1) AND id <> $2 AND deleted_at IS NULL
    UNION ALL
    SELECT 1 FROM register_requests
    WHERE lower(username) = lower($1) AND status = 'pending'
)
`

const changeUsernameSQL = `
UPDATE users SET username = $2 WHERE id = $1 AND deleted_at IS NULL
`

const insertUsernameChangeSQL = `
INSERT INTO user_username_changes (user_id, old_username, new_username)
VALUES ($1, $2, $3)
RETURNING created_at
`

// ChangeUsername 修改用户自己的用户名：锁定用户行后校验配额与占用，写入新用户名并记录本次修改。
// 配额用尽返回 429；目标用户名已被占用时返回 409；allowReserved 为 false 时拒绝系统保留名称。
// 用户名大小写不敏感，仅修改大小写也算一次修改。
func ChangeUsername(
	ctx context.Context,
	userID int64,
	newUsername string,
	allowReserved bool,
) (*UsernameChangeResult, *errs.Error) {
	if err := validation.ValidateNewUsername(newUsername); err != nil {
		return nil, err
	}
	if !allowReserved {
		if err := validation.ValidateReservedUsername(newUsername); err != nil {
			return nil, err
		}
	}

	tx, err := db.R.Begin(ctx)
	if err != nil {
		return nil, errs.CreateAndLogInternalError(err, "Failed to begin transaction for changing username")
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var oldUsername string
	if err := tx.QueryRow(ctx, lockUserUsernameSQL, userID).Scan(&oldUsername); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errs.NotFoundError().AppendDetails("用户不存在")
		}
		return nil, errs.CreatePGError(err, "用户", "Failed to lock user for username change")
	}
	if oldUsername == newUsername {
		return nil, errs.BadRequestError().AppendDetails("新用户名与当前用户名相同")
	}

	stats, err := queryUsernameChangeStatsAt(ctx, tx, userID)
	if err != nil {
		return nil, errs.CreatePGError(err, "用户名修改记录", "Failed to query username change quota")
	}
	if stats.used >= UsernameChangeLimit {
		return nil, errs.RateLimitExceededError().
			AppendDetails(fmt.Sprintf("一年内最多修改 %d 次用户名，修改次数已用完", UsernameChangeLimit))
	}

	// 占用检查必须与写入处于同一事务：并发注册可能在本事务提交前占走目标用户名，由唯一索引兜底。
	var taken bool
	if err := tx.QueryRow(ctx, usernameTakenByOtherSQL, newUsername, userID).Scan(&taken); err != nil {
		return nil, errs.CreatePGError(err, "用户名占用信息", "Failed to check username availability")
	}
	if taken {
		return nil, errs.ConflictError().AppendDetails("用户名已被使用")
	}

	if _, err := tx.Exec(ctx, changeUsernameSQL, userID, newUsername); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, errs.ConflictError().AppendDetails("用户名已被使用")
		}
		return nil, errs.CreatePGError(err, "用户", "Failed to update username")
	}

	var changedAt time.Time
	if err := tx.QueryRow(ctx, insertUsernameChangeSQL, userID, oldUsername, newUsername).
		Scan(&changedAt); err != nil {
		return nil, errs.CreatePGError(err, "用户名修改记录", "Failed to record username change")
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, errs.CreateAndLogInternalError(err, "Failed to commit transaction for changing username")
	}

	db.R.Del(ctx,
		UserCacheKey(userID),
		UserIDCacheKey(oldUsername), UserIDCacheKey(newUsername),
		UsernameExistsCacheKey(oldUsername), UsernameExistsCacheKey(newUsername),
	)

	quota := UsernameChangeQuota{
		Used:          stats.used + 1,
		LastChangedAt: null.TimeFrom(changedAt),
	}
	if remaining := UsernameChangeLimit - quota.Used; remaining > 0 {
		quota.Remaining = remaining
	} else if stats.oldest.Valid {
		quota.NextAvailableAt = null.TimeFrom(stats.oldest.Time.Add(UsernameChangeWindow))
	}

	return &UsernameChangeResult{
		OldUsername: oldUsername,
		Username:    newUsername,
		Quota:       quota,
	}, nil
}
