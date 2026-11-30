package experience

import (
	"context"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/platform/db"
	appsvc "fdfz-student-id/internal/service/app"
	presencesvc "fdfz-student-id/internal/service/presence"
)

const (
	lockUserForExperienceSQL = `
SELECT 1 FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE
`
	ensureExperienceRowSQL = `
INSERT INTO user_experience (user_id) VALUES ($1)
ON CONFLICT (user_id) DO NOTHING
`
	addExperienceSQL = `
UPDATE user_experience
SET experience = experience + $2
WHERE user_id = $1
`
)

// LoginExperience 返回连续登录第 day 天应发放的经验：
// 5 + min(10, 2*floor((day-1)/7)) + 10*[day 是 7 的倍数]。
func LoginExperience(day int32) int64 {
	if day <= 0 {
		return 0
	}
	extra := int64(2 * ((day - 1) / 7))
	if extra > 10 {
		extra = 10
	}
	amount := 5 + extra
	if day%7 == 0 {
		amount += 10
	}
	return amount
}

// GrantDailyLoginExperience 结算每日登录经验：连续登录天数由 presence 服务更新，本函数只按天数发放经验。
// 同一用户并发登录时由 presence 的 users 行锁串行化，只有当天第一次登录会发放经验。
func GrantDailyLoginExperience(ctx context.Context, userID int64) (*DailyExperienceGrant, *errs.Error) {
	if userID <= 0 {
		return nil, errs.BadRequestError().AppendDetails("用户 ID 格式错误")
	}

	tx, e := db.R.Begin(ctx)
	if e != nil {
		return nil, errs.CreatePGError(e, "经验", "Failed to begin transaction")
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	update, err := presencesvc.ApplyLogin(ctx, tx, userID)
	if err != nil {
		return nil, err
	}
	if update.AlreadyRecorded {
		if e := tx.Commit(ctx); e != nil {
			return nil, errs.CreatePGError(e, "登录", "Failed to commit daily login")
		}
		return &DailyExperienceGrant{}, nil
	}

	if _, e := tx.Exec(ctx, ensureExperienceRowSQL, userID); e != nil {
		return nil, errs.CreatePGError(e, "经验", "Failed to initialize user experience")
	}
	amount := LoginExperience(update.Days)
	if _, e := tx.Exec(ctx, addExperienceSQL, userID, amount); e != nil {
		return nil, errs.CreatePGError(e, "经验", "Failed to add daily login experience")
	}
	if err := insertExperienceLogAt(ctx, tx, userID, appsvc.CoreAppID, 0, amount, "每日登录"); err != nil {
		return nil, err
	}
	if e := tx.Commit(ctx); e != nil {
		return nil, errs.CreatePGError(e, "登录", "Failed to commit daily login")
	}

	return &DailyExperienceGrant{
		Granted: true,
		Amount:  amount,
	}, nil
}
