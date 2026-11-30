package experience

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/platform/db"
)

const setUserExperienceSQL = `
INSERT INTO user_experience (user_id, experience)
VALUES ($1, $2)
ON CONFLICT (user_id) DO UPDATE
SET experience = EXCLUDED.experience
`

// SetByAdmin 把用户总经验设置为指定值，并在经验实际变化时写入变动记录。
// 与每日登录、应用发放经验共用 users 行锁，保证同一用户的经验修改串行化。
// 变动记录写入操作管理员 ID；经验未变化时不写记录，返回的 Delta 为 0。
func SetByAdmin(ctx context.Context, operatorUserID, userID, experience int64, reason string) (*SetResult, *errs.Error) {
	if operatorUserID <= 0 {
		return nil, errs.BadRequestError().AppendDetails("操作人 ID 格式错误")
	}
	if userID <= 0 {
		return nil, errs.BadRequestError().AppendDetails("用户 ID 格式错误")
	}
	if experience < 0 {
		return nil, errs.BadRequestError().AppendDetails("经验值不能为负数")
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

	// 与每日登录共用 users 行锁，避免与并发发放经验交错。
	var one int
	if e := tx.QueryRow(ctx, lockUserForExperienceSQL, userID).Scan(&one); e != nil {
		if errors.Is(e, pgx.ErrNoRows) {
			return nil, errs.NotFoundError().AppendDetails("用户不存在")
		}
		return nil, errs.CreatePGError(e, "经验", "Failed to lock user for experience update")
	}

	var current int64
	if e := tx.QueryRow(ctx, getUserExperienceSQL, userID).Scan(&current); e != nil {
		return nil, errs.CreatePGError(e, "经验", "Failed to get user experience")
	}

	delta := experience - current
	if delta != 0 {
		if _, e := tx.Exec(ctx, setUserExperienceSQL, userID, experience); e != nil {
			return nil, errs.CreatePGError(e, "经验", "Failed to set user experience")
		}
		if err := insertExperienceLogAt(ctx, tx, userID, 0, operatorUserID, delta, reason); err != nil {
			return nil, err
		}
	}
	if e := tx.Commit(ctx); e != nil {
		return nil, errs.CreatePGError(e, "经验", "Failed to commit experience update")
	}

	info := buildLevelInfo(experience)
	return &SetResult{LevelInfo: *info, Delta: delta}, nil
}
