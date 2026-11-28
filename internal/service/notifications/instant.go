package notifications

import (
	"context"

	"github.com/jackc/pgx/v5"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	"fdfz-student-id/internal/platform/db"
)

// instantTakeLimit 限制单次读取数量，避免大量积压时返回过大响应；前端可继续轮询取走剩余部分。
const instantTakeLimit = 100

const insertInstantSQL = `
INSERT INTO instant_notifications (user_id, app_id, sender_user_id, icon, title, description, ext)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING id, user_id, app_id, sender_user_id, icon, title, description, ext, created_at`

// takeInstantSQL 在删除的同时返回通知，保证同一条即时通知只会被一个读取请求取走。
const takeInstantSQL = `
WITH picked AS (
    SELECT id FROM instant_notifications
    WHERE user_id = $1
    ORDER BY created_at, id
    LIMIT $2
),
deleted AS (
    DELETE FROM instant_notifications i
    USING picked p
    WHERE i.id = p.id
    RETURNING i.id, i.user_id, i.app_id, i.sender_user_id, i.icon, i.title, i.description, i.ext, i.created_at
)
SELECT d.id, d.user_id,
       d.app_id, COALESCE(a.name, ''), COALESCE(a.namespace, ''),
       d.sender_user_id, COALESCE(su.username, ''), su.nickname,
       d.icon, d.title, d.description, d.ext, d.created_at
FROM deleted d
LEFT JOIN apps a ON a.id = d.app_id
LEFT JOIN users su ON su.id = d.sender_user_id
ORDER BY d.created_at, d.id`

const deleteStaleInstantSQL = `
DELETE FROM instant_notifications
WHERE created_at < now() - interval '30 days'`

// CreateInstant 写入一条即时通知；来源必须且只能指定应用或管理员之一。
func CreateInstant(
	ctx context.Context,
	userID int64,
	source Source,
	msg Message,
) (*model.InstantNotification, *errs.Error) {
	if (source.App == nil) == (source.UserID == 0) {
		return nil, errs.BadRequestError().AppendDetails("即时通知来源必须且只能有一个")
	}

	ext := msg.Ext
	if ext == nil {
		ext = map[string]any{}
	}

	var appID any
	if source.App != nil {
		appID = source.App.ID
	}
	var senderUserID any
	if source.UserID > 0 {
		senderUserID = source.UserID
	}

	notification := &model.InstantNotification{}
	if source.App != nil {
		notification.AppName = source.App.Name
		notification.AppNamespace = source.App.Namespace
	}
	err := db.R.QueryRow(
		ctx, insertInstantSQL,
		userID, appID, senderUserID, msg.Icon, msg.Title, msg.Desc, ext,
	).Scan(
		&notification.ID,
		&notification.UserID,
		&notification.AppID,
		&notification.SenderUserID,
		&notification.Icon,
		&notification.Title,
		&notification.Desc,
		&notification.Ext,
		&notification.CreatedAt,
	)
	if err != nil {
		return nil, errs.CreatePGError(err, "即时通知", "Failed to create instant notification").
			AppendDetails("即时通知写入失败")
	}
	if notification.Ext == nil {
		notification.Ext = map[string]any{}
	}
	return notification, nil
}

// TakeInstant 取走并删除用户最多 instantTakeLimit 条待展示的即时通知。
func TakeInstant(ctx context.Context, userID int64) ([]*model.InstantNotification, *errs.Error) {
	if userID <= 0 {
		return nil, errs.BadRequestError().AppendDetails("用户 ID 格式错误")
	}

	rows, err := db.R.Query(ctx, takeInstantSQL, userID, instantTakeLimit)
	if err != nil {
		return nil, errs.CreatePGError(err, "即时通知", "Failed to take instant notifications").
			AppendDetails("即时通知读取失败")
	}
	defer rows.Close()

	notifications := make([]*model.InstantNotification, 0)
	for rows.Next() {
		notification, e := scanInstant(rows)
		if e != nil {
			return nil, errs.CreatePGError(e, "即时通知", "Failed to scan instant notification").
				AppendDetails("即时通知解析失败")
		}
		notifications = append(notifications, notification)
	}
	if err := rows.Err(); err != nil {
		return nil, errs.CreatePGError(err, "即时通知", "Failed to iterate instant notifications").
			AppendDetails("即时通知读取失败")
	}
	return notifications, nil
}

func scanInstant(row pgx.Row) (*model.InstantNotification, error) {
	notification := &model.InstantNotification{}
	err := row.Scan(
		&notification.ID,
		&notification.UserID,
		&notification.AppID,
		&notification.AppName,
		&notification.AppNamespace,
		&notification.SenderUserID,
		&notification.SenderUsername,
		&notification.SenderNickname,
		&notification.Icon,
		&notification.Title,
		&notification.Desc,
		&notification.Ext,
		&notification.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	if notification.Ext == nil {
		notification.Ext = map[string]any{}
	}
	return notification, nil
}

// DeleteStaleInstant 清理超过 30 天仍未读取的即时通知。
func DeleteStaleInstant(ctx context.Context) (int64, *errs.Error) {
	tag, err := db.R.Exec(ctx, deleteStaleInstantSQL)
	if err != nil {
		return 0, errs.CreatePGError(err, "即时通知", "Failed to delete stale instant notifications")
	}
	return tag.RowsAffected(), nil
}
