package presence

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/guregu/null/v6"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/platform/db"
)

const (
	// HeartbeatInterval 是客户端建议心跳间隔。
	HeartbeatInterval = 30 * time.Second
	// OnlineThreshold 是判定在线的时间窗口：最后一次心跳距今不超过 60 秒。
	OnlineThreshold = 60 * time.Second
	// cacheTTL 保留最近在线信息，供 Redis 落库前/过期后的展示回退。
	cacheTTL = 24 * time.Hour
)

const (
	// HeartbeatIntervalSeconds 和 OnlineThresholdSeconds 用于 API 响应，避免客户端硬编码。
	HeartbeatIntervalSeconds = int64(HeartbeatInterval / time.Second)
	OnlineThresholdSeconds   = int64(OnlineThreshold / time.Second)

	onlineSetKey = "student_id:presence:online"
	dirtySetKey  = "student_id:presence:dirty"
)

// View 是在线状态对外的展示结构。
// LastSeenAt / LastSeenAppID 为 nil 表示没有可用的在线记录。
type View struct {
	Online        bool       `json:"online"`
	LastSeenAt    *time.Time `json:"last_seen_at"`
	LastSeenAppID *int64     `json:"last_seen_app_id"`
}

func userKey(userID int64) string {
	return fmt.Sprintf("student_id:presence:user:%d", userID)
}

// heartbeatScript 原子更新实时状态、在线集合和待落库集合。
var heartbeatScript = redis.NewScript(`
redis.call('HSET', KEYS[1], 'last_seen_at', ARGV[1], 'last_seen_app_id', ARGV[2])
redis.call('EXPIRE', KEYS[1], ARGV[3])
redis.call('ZADD', KEYS[2], ARGV[1], ARGV[4])
redis.call('SADD', KEYS[3], ARGV[4])
return 1
`)

// Heartbeat 记录一次用户心跳并返回最新在线状态。
// appID 是本次心跳来源应用；0 表示未知来源。
func Heartbeat(ctx context.Context, userID, appID int64) (*View, *errs.Error) {
	if userID <= 0 {
		return nil, errs.BadRequestError().AppendDetails("用户 ID 格式错误")
	}

	now := time.Now().UTC()
	nowMillis := now.UnixMilli()
	appIDText := "0"
	if appID > 0 {
		appIDText = strconv.FormatInt(appID, 10)
	}

	err := heartbeatScript.Run(
		ctx,
		db.R,
		[]string{userKey(userID), onlineSetKey, dirtySetKey},
		nowMillis,
		appIDText,
		int64(cacheTTL/time.Second),
		userID,
	).Err()
	if err != nil {
		return nil, errs.CreateAndLogInternalError(err, "Failed to record user heartbeat").AppendDetails("Redis 错误")
	}

	view := &View{
		Online:     true,
		LastSeenAt: &now,
	}
	if appID > 0 {
		view.LastSeenAppID = &appID
	}
	return view, nil
}

// Get 返回单个用户的在线状态。优先读 Redis，缺失时回退数据库。
func Get(ctx context.Context, userID int64) (*View, *errs.Error) {
	if userID <= 0 {
		return nil, errs.BadRequestError().AppendDetails("用户 ID 格式错误")
	}

	view, found, err := getRedis(ctx, userID)
	if err != nil {
		// 在线状态是展示型数据，Redis 故障时降级到持久化快照，不阻断个人主页。
		slog.Warn("Failed to read presence from Redis, fallback to database", "user_id", userID, "error", err.Info)
	} else if found {
		return view, nil
	}

	return getDB(ctx, userID)
}

// OnlineIDs 返回当前在线用户 ID 列表（来自 Redis 在线集合，按心跳时间窗口过滤）。
// 搜索的在线标签使用该结果构建 SQL 条件；Redis 故障时返回错误而不是回退到滞后的数据库快照。
func OnlineIDs(ctx context.Context) ([]int64, *errs.Error) {
	cutoff := strconv.FormatInt(time.Now().Add(-OnlineThreshold).UnixMilli(), 10)
	members, err := db.R.ZRangeByScore(ctx, onlineSetKey, &redis.ZRangeBy{
		Min: cutoff,
		Max: "+inf",
	}).Result()
	if err != nil {
		return nil, errs.CreateAndLogInternalError(err, "Failed to list online users").AppendDetails("Redis 错误")
	}

	ids := make([]int64, 0, len(members))
	for _, member := range members {
		id, parseErr := strconv.ParseInt(member, 10, 64)
		if parseErr != nil || id <= 0 {
			continue
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// GetMany 批量返回在线状态；不存在的用户返回 online=false、时间字段为 nil。
func GetMany(ctx context.Context, userIDs []int64) (map[int64]*View, *errs.Error) {
	views := make(map[int64]*View, len(userIDs))
	if len(userIDs) == 0 {
		return views, nil
	}

	// 去重并保持输入顺序，避免重复查询。
	unique := make([]int64, 0, len(userIDs))
	seen := make(map[int64]struct{}, len(userIDs))
	for _, id := range userIDs {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
		views[id] = &View{}
	}
	if len(unique) == 0 {
		return views, nil
	}

	// 在线集合只用于在线人数/列表，查询时顺手清理过期成员。
	pruneOnlineSet(ctx)

	pipe := db.R.Pipeline()
	cmds := make(map[int64]*redis.MapStringStringCmd, len(unique))
	for _, id := range unique {
		cmds[id] = pipe.HGetAll(ctx, userKey(id))
	}
	_, err := pipe.Exec(ctx)
	if err != nil && !errors.Is(err, redis.Nil) {
		slog.Warn("Failed to read presence batch from Redis, fallback to database", "error", err)
		return getManyDB(ctx, unique, views)
	}

	missing := make([]int64, 0, len(unique))
	for _, id := range unique {
		view, found, err := parseHash(cmds[id].Val())
		if err != nil {
			slog.Warn("Invalid presence hash, fallback to database", "user_id", id, "error", err)
			missing = append(missing, id)
			continue
		}
		if found {
			views[id] = view
		} else {
			missing = append(missing, id)
		}
	}

	if len(missing) == 0 {
		return views, nil
	}
	return getManyDB(ctx, missing, views)
}

func getRedis(ctx context.Context, userID int64) (*View, bool, *errs.Error) {
	values, err := db.R.HGetAll(ctx, userKey(userID)).Result()
	if err != nil {
		return nil, false, errs.CreateAndLogInternalError(err, "Failed to read presence from Redis").AppendDetails("Redis 错误")
	}
	if len(values) == 0 {
		return nil, false, nil
	}
	view, found, e := parseHash(values)
	if e != nil {
		slog.Warn("Invalid presence hash, deleting and falling back to database", "user_id", userID, "error", e)
		db.R.Del(ctx, userKey(userID))
		return nil, false, nil
	}
	return view, found, nil
}

func parseHash(values map[string]string) (*View, bool, error) {
	lastSeenRaw := values["last_seen_at"]
	if lastSeenRaw == "" {
		return nil, false, nil
	}
	millis, err := strconv.ParseInt(lastSeenRaw, 10, 64)
	if err != nil || millis <= 0 {
		return nil, false, fmt.Errorf("invalid last_seen_at %q", lastSeenRaw)
	}
	lastSeen := time.UnixMilli(millis).UTC()

	view := &View{
		Online:     time.Since(lastSeen) <= OnlineThreshold,
		LastSeenAt: &lastSeen,
	}
	if appRaw := values["last_seen_app_id"]; appRaw != "" {
		if appID, err := strconv.ParseInt(appRaw, 10, 64); err == nil && appID > 0 {
			view.LastSeenAppID = &appID
		}
	}
	return view, true, nil
}

func pruneOnlineSet(ctx context.Context) {
	cutoff := time.Now().Add(-OnlineThreshold).UnixMilli()
	if err := db.R.ZRemRangeByScore(ctx, onlineSetKey, "-inf", strconv.FormatInt(cutoff, 10)).Err(); err != nil {
		slog.Warn("Failed to prune online presence set", "error", err)
	}
}

const getDBPresenceSQL = `
SELECT last_seen_at, last_seen_app_id
FROM user_presence
WHERE user_id = $1
`

func getDB(ctx context.Context, userID int64) (*View, *errs.Error) {
	var (
		lastSeen  time.Time
		lastAppID null.Int64
	)
	err := db.R.QueryRow(ctx, getDBPresenceSQL, userID).Scan(&lastSeen, &lastAppID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return &View{}, nil
		}
		return nil, errs.CreatePGError(err, "在线状态", "Failed to read presence from database")
	}
	return viewFromRow(lastSeen, lastAppID), nil
}

func getManyDB(ctx context.Context, userIDs []int64, views map[int64]*View) (map[int64]*View, *errs.Error) {
	if len(userIDs) == 0 {
		return views, nil
	}
	rows, err := db.R.Query(ctx, `
SELECT user_id, last_seen_at, last_seen_app_id
FROM user_presence
WHERE user_id = ANY($1)
`, userIDs)
	if err != nil {
		return nil, errs.CreatePGError(err, "在线状态", "Failed to batch read presence from database")
	}
	defer rows.Close()

	for rows.Next() {
		var (
			userID   int64
			lastSeen time.Time
			lastApp  null.Int64
		)
		if err := rows.Scan(&userID, &lastSeen, &lastApp); err != nil {
			return nil, errs.CreatePGError(err, "在线状态", "Failed to scan presence from database")
		}
		views[userID] = viewFromRow(lastSeen, lastApp)
	}
	if err := rows.Err(); err != nil {
		return nil, errs.CreatePGError(err, "在线状态", "Failed to iterate presence rows")
	}
	return views, nil
}

func viewFromRow(lastSeen time.Time, lastAppID null.Int64) *View {
	lastSeen = lastSeen.UTC()
	view := &View{
		Online:     time.Since(lastSeen) <= OnlineThreshold,
		LastSeenAt: &lastSeen,
	}
	if lastAppID.Valid && lastAppID.Int64 > 0 {
		appID := lastAppID.Int64
		view.LastSeenAppID = &appID
	}
	return view
}
