package experience

import (
	"context"
	"time"

	"github.com/guregu/null/v6"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/platform/db"
)

// LogEntry 是一条经验变动记录。
type LogEntry struct {
	ID           int64     `json:"id"`
	Delta        int64     `json:"delta"`
	Reason       string    `json:"reason"`
	AppID        *int64    `json:"app_id"`
	AppName      string    `json:"app_name,omitempty"`
	AppNamespace string    `json:"app_namespace,omitempty"`
	CreatedAt    time.Time `json:"created_at"`

	// OperatorUserID 是执行本次变动的管理员 ID，仅管理员修改经验时写入。
	// 该字段只向拥有 users.experience.write 的调用方返回，普通用户读取自己的记录时省略。
	OperatorUserID *int64 `json:"operator_user_id,omitempty"`
}

const insertExperienceLogSQL = `
INSERT INTO user_experience_logs (user_id, app_id, operator_user_id, delta, reason)
VALUES ($1, $2, $3, $4, $5)
`

// insertExperienceLogAt 在调用方事务内写入经验变动记录。
// appID 与 operatorUserID 为 0 时写入 NULL；应用发放与管理员修改互斥，系统发放两者均为 NULL。
func insertExperienceLogAt(
	ctx context.Context,
	dh db.Handle,
	userID, appID, operatorUserID, delta int64,
	reason string,
) *errs.Error {
	var app, operator any
	if appID > 0 {
		app = appID
	}
	if operatorUserID > 0 {
		operator = operatorUserID
	}
	if _, err := dh.Exec(ctx, insertExperienceLogSQL, userID, app, operator, delta, reason); err != nil {
		return errs.CreatePGError(err, "经验变动记录", "Failed to insert experience log")
	}
	return nil
}

const countExperienceLogsSQL = `
SELECT count(*) FROM user_experience_logs WHERE user_id = $1
`

const listExperienceLogsSQL = `
SELECT l.id, l.delta, l.reason, l.app_id, COALESCE(a.name, ''), COALESCE(a.namespace, ''), l.operator_user_id, l.created_at
FROM user_experience_logs l
LEFT JOIN apps a ON a.id = l.app_id
WHERE l.user_id = $1
ORDER BY l.created_at DESC, l.id DESC
LIMIT $2 OFFSET $3
`

// ListLogs 分页返回用户的经验变动记录。
func ListLogs(ctx context.Context, userID int64, limit, offset int32) ([]*LogEntry, int64, *errs.Error) {
	if userID <= 0 {
		return nil, 0, errs.BadRequestError().AppendDetails("用户 ID 格式错误")
	}

	var count int64
	if err := db.R.QueryRow(ctx, countExperienceLogsSQL, userID).Scan(&count); err != nil {
		return nil, 0, errs.CreatePGError(err, "经验变动记录", "Failed to count experience logs")
	}

	rows, err := db.R.Query(ctx, listExperienceLogsSQL, userID, limit, offset)
	if err != nil {
		return nil, 0, errs.CreatePGError(err, "经验变动记录", "Failed to list experience logs")
	}
	defer rows.Close()

	logs := make([]*LogEntry, 0, limit)
	for rows.Next() {
		var (
			entry      LogEntry
			appID      null.Int64
			appName    string
			appNS      string
			operatorID null.Int64
			createdAt  time.Time
		)
		if err := rows.Scan(&entry.ID, &entry.Delta, &entry.Reason, &appID, &appName, &appNS, &operatorID, &createdAt); err != nil {
			return nil, 0, errs.CreatePGError(err, "经验变动记录", "Failed to scan experience log")
		}
		if appID.Valid {
			id := appID.Int64
			entry.AppID = &id
			entry.AppName = appName
			entry.AppNamespace = appNS
		}
		if operatorID.Valid {
			id := operatorID.Int64
			entry.OperatorUserID = &id
		}
		entry.CreatedAt = createdAt
		logs = append(logs, &entry)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, errs.CreatePGError(err, "经验变动记录", "Failed to iterate experience logs")
	}
	return logs, count, nil
}
