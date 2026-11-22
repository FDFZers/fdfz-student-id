package presence

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"time"

	"fdfz-student-id/internal/db"
	"fdfz-student-id/internal/errs"

	"github.com/guregu/null/v6"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
)

const (
	flushBatchSize = 500
	flushLockKey   = "student_id:presence:flush:lock"
	flushLockTTL   = 9 * time.Minute
)

var releaseFlushLockScript = redis.NewScript(`
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('DEL', KEYS[1])
end
return 0
`)

const upsertPresenceSQL = `
INSERT INTO user_presence (user_id, last_seen_at, last_seen_app_id)
SELECT u.id, $2, a.id
FROM users u
LEFT JOIN apps a ON a.id = $3
WHERE u.id = $1 AND u.deleted_at IS NULL
ON CONFLICT (user_id) DO UPDATE
SET last_seen_at = EXCLUDED.last_seen_at,
    last_seen_app_id = EXCLUDED.last_seen_app_id,
    updated_at = now()
WHERE user_presence.last_seen_at < EXCLUDED.last_seen_at
`

// FlushDirty 把 Redis 中待持久化的在线记录批量写入 user_presence。
// 该函数由每 10 分钟运行一次的定时任务调用，使用 Redis 锁避免多实例重复执行。
// 任意一批写库失败时保留对应 dirty 成员，下一轮重试；重复写入是幂等的。
func FlushDirty(ctx context.Context) (int, *errs.Error) {
	ids, err := db.R.SMembers(ctx, dirtySetKey).Result()
	if err != nil {
		return 0, errs.CreateAndLogInternalError(err, "Failed to list dirty presence users").AppendDetails("Redis 错误")
	}
	if len(ids) == 0 {
		return 0, nil
	}

	lockToken := strconv.FormatInt(time.Now().UnixNano(), 10)
	locked, err := db.R.SetNX(ctx, flushLockKey, lockToken, flushLockTTL).Result()
	if err != nil {
		return 0, errs.CreateAndLogInternalError(err, "Failed to acquire presence flush lock").AppendDetails("Redis 错误")
	}
	if !locked {
		slog.Info("Presence flush already running, skipping")
		return 0, nil
	}
	defer func() {
		if err := releaseFlushLockScript.Run(ctx, db.R, []string{flushLockKey}, lockToken).Err(); err != nil {
			slog.Warn("Failed to release presence flush lock", "error", err)
		}
	}()

	userIDs := make([]int64, 0, len(ids))
	for _, raw := range ids {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			// 非法成员不应该存在；清掉以免阻塞后续 flush。
			_ = db.R.SRem(ctx, dirtySetKey, raw).Err()
			continue
		}
		userIDs = append(userIDs, id)
	}

	flushed := 0
	for start := 0; start < len(userIDs); start += flushBatchSize {
		end := min(start+flushBatchSize, len(userIDs))
		count, err := flushBatch(ctx, userIDs[start:end])
		if err != nil {
			return flushed, err
		}
		flushed += count
	}
	return flushed, nil
}

type flushRow struct {
	userID   int64
	lastSeen time.Time
	appID    null.Int64
}

func flushBatch(ctx context.Context, ids []int64) (int, *errs.Error) {
	pipe := db.R.Pipeline()
	cmds := make(map[int64]*redis.MapStringStringCmd, len(ids))
	for _, id := range ids {
		cmds[id] = pipe.HGetAll(ctx, userKey(id))
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		return 0, errs.CreateAndLogInternalError(err, "Failed to read presence batch for flush").AppendDetails("Redis 错误")
	}

	rows := make([]flushRow, 0, len(ids))
	for _, id := range ids {
		values := cmds[id].Val()
		if len(values) == 0 {
			continue
		}
		lastSeenRaw := values["last_seen_at"]
		millis, err := strconv.ParseInt(lastSeenRaw, 10, 64)
		if err != nil || millis <= 0 {
			slog.Warn("Skipping invalid presence flush row", "user_id", id, "last_seen_at", lastSeenRaw)
			continue
		}
		row := flushRow{
			userID:   id,
			lastSeen: time.UnixMilli(millis).UTC(),
		}
		if appRaw := values["last_seen_app_id"]; appRaw != "" {
			if appID, err := strconv.ParseInt(appRaw, 10, 64); err == nil && appID > 0 {
				row.appID = null.IntFrom(appID)
			}
		}
		rows = append(rows, row)
	}

	if len(rows) > 0 {
		batch := &pgx.Batch{}
		for _, row := range rows {
			batch.Queue(upsertPresenceSQL, row.userID, row.lastSeen, row.appID)
		}
		results := db.R.SendBatch(ctx, batch)
		var firstErr error
		for range rows {
			if _, err := results.Exec(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if err := results.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		if firstErr != nil {
			return 0, errs.CreatePGError(firstErr, "在线状态", "Failed to persist presence batch")
		}
	}

	// 无哈希的成员也一并清理，避免脏集合永久堆积。
	if err := db.R.SRem(ctx, dirtySetKey, idsToAny(ids)...).Err(); err != nil {
		return len(rows), errs.CreateAndLogInternalError(err, "Failed to clear dirty presence users").AppendDetails("Redis 错误")
	}
	return len(rows), nil
}

func idsToAny(ids []int64) []any {
	values := make([]any, len(ids))
	for i, id := range ids {
		values[i] = id
	}
	return values
}
