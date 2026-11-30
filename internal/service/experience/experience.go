package experience

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	"fdfz-student-id/internal/platform/db"
)

const getUserExperienceSQL = `
SELECT COALESCE(e.experience, 0)
FROM users u
LEFT JOIN user_experience e ON e.user_id = u.id
WHERE u.id = $1 AND u.deleted_at IS NULL
`

const getUsersExperienceSQL = `
SELECT u.id, COALESCE(e.experience, 0)
FROM users u
LEFT JOIN user_experience e ON e.user_id = u.id
WHERE u.id = ANY($1) AND u.deleted_at IS NULL
`

// Get 返回用户等级与总经验；用户不存在时返回 404。
func Get(ctx context.Context, userID int64) (*LevelInfo, *errs.Error) {
	if userID <= 0 {
		return nil, errs.BadRequestError().AppendDetails("用户 ID 格式错误")
	}

	var experience int64
	err := db.R.QueryRow(ctx, getUserExperienceSQL, userID).Scan(&experience)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errs.NotFoundError().AppendDetails("用户不存在")
		}
		return nil, errs.CreatePGError(err, "经验", "Failed to get user experience")
	}

	return buildLevelInfo(experience), nil
}

// GetMany 批量返回用户等级与经验，供用户资料、搜索与关系列表附加展示。
func GetMany(ctx context.Context, userIDs []int64) (map[int64]*LevelInfo, *errs.Error) {
	result := make(map[int64]*LevelInfo, len(userIDs))
	if len(userIDs) == 0 {
		return result, nil
	}

	unique := make([]int64, 0, len(userIDs))
	for _, id := range userIDs {
		if id <= 0 {
			continue
		}
		if _, ok := result[id]; ok {
			continue
		}
		result[id] = &LevelInfo{Level: 1}
		unique = append(unique, id)
	}
	if len(unique) == 0 {
		return result, nil
	}

	rows, err := db.R.Query(ctx, getUsersExperienceSQL, unique)
	if err != nil {
		return nil, errs.CreatePGError(err, "经验", "Failed to list user experience")
	}
	defer rows.Close()

	for rows.Next() {
		var (
			userID     int64
			experience int64
		)
		if err := rows.Scan(&userID, &experience); err != nil {
			return nil, errs.CreatePGError(err, "经验", "Failed to scan user experience")
		}
		result[userID] = buildLevelInfo(experience)
	}
	if err := rows.Err(); err != nil {
		return nil, errs.CreatePGError(err, "经验", "Failed to iterate user experience")
	}
	return result, nil
}

const upsertGrantedExperienceSQL = `
INSERT INTO user_experience (user_id, experience)
VALUES ($1, $2)
ON CONFLICT (user_id) DO UPDATE
SET experience = user_experience.experience + EXCLUDED.experience
RETURNING experience
`

// GrantByApp 增加用户经验、写入变动记录并返回更新后的等级信息。
// 调用方必须先校验应用经验权限、用户授权与 reason；本函数只负责并发安全地累加经验。
func GrantByApp(
	ctx context.Context,
	app *model.OAuthApp,
	userID, amount int64,
	reason string,
) (*LevelInfo, *errs.Error) {
	if app == nil {
		return nil, errs.InvalidTokenError().AppendDetails("客户端认证失败").Seal()
	}
	if userID <= 0 {
		return nil, errs.BadRequestError().AppendDetails("用户 ID 格式错误")
	}
	if amount <= 0 {
		return nil, errs.BadRequestError().AppendDetails("经验值必须为正整数")
	}
	if amount > MaxGrantAmount {
		return nil, errs.BadRequestError().AppendDetails("单次增加的经验值过大")
	}
	if strings.TrimSpace(reason) == "" {
		return nil, errs.BadRequestError().AppendDetails("未提供经验变动原因")
	}

	tx, e := db.R.Begin(ctx)
	if e != nil {
		return nil, errs.CreatePGError(e, "经验", "Failed to begin transaction")
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	// 与每日登录共用 users 行锁，保证同一用户的经验累加串行化。
	var one int
	if e := tx.QueryRow(ctx, lockUserForExperienceSQL, userID).Scan(&one); e != nil {
		if errors.Is(e, pgx.ErrNoRows) {
			return nil, errs.NotFoundError().AppendDetails("用户不存在")
		}
		return nil, errs.CreatePGError(e, "经验", "Failed to lock user for experience grant")
	}

	var experience int64
	if e := tx.QueryRow(ctx, upsertGrantedExperienceSQL, userID, amount).Scan(&experience); e != nil {
		return nil, errs.CreatePGError(e, "经验", "Failed to grant user experience")
	}
	if err := insertExperienceLogAt(ctx, tx, userID, app.ID, 0, amount, reason); err != nil {
		return nil, err
	}
	if e := tx.Commit(ctx); e != nil {
		return nil, errs.CreatePGError(e, "经验", "Failed to commit experience grant")
	}

	return buildLevelInfo(experience), nil
}
