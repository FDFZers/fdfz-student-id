package model

import (
	"time"

	"github.com/guregu/null/v6"
)

// UserPresence 是用户在线状态的持久化快照，对应 user_presence 表。
// 实时在线状态以 Redis 为准，本表仅由后台任务异步写入。
type UserPresence struct {
	UserID        int64      `json:"user_id" db:"user_id"`
	LastSeenAt    time.Time  `json:"last_seen_at" db:"last_seen_at"`
	LastSeenAppID null.Int64 `json:"last_seen_app_id" db:"last_seen_app_id"`
	UpdatedAt     time.Time  `json:"updated_at" db:"updated_at"`
}
