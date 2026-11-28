package presence

import (
	"context"
	"errors"
	"time"

	"github.com/guregu/null/v6"
	"github.com/jackc/pgx/v5"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/platform/db"
)

// loginZone 固定为北京时间：连续登录按北京时间自然日切换，不依赖容器内的 tzdata。
var loginZone = time.FixedZone("Asia/Shanghai", 8*60*60)

const (
	lockUserForLoginStreakSQL = `
SELECT 1 FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE
`
	ensureLoginStreakRowSQL = `
INSERT INTO user_login_streak (user_id) VALUES ($1)
ON CONFLICT (user_id) DO NOTHING
`
	lockLoginStreakSQL = `
SELECT login_streak, annual_login_days, last_login_on
FROM user_login_streak
WHERE user_id = $1
FOR UPDATE
`
	updateLoginStreakSQL = `
UPDATE user_login_streak
SET login_streak      = $2,
    annual_login_days = $3,
    last_login_on     = $4
WHERE user_id = $1
`
	getLoginStreakSQL = `
SELECT login_streak, annual_login_days, last_login_on
FROM user_login_streak
WHERE user_id = $1
`
	getLoginStreaksSQL = `
SELECT user_id, login_streak, annual_login_days, last_login_on
FROM user_login_streak
WHERE user_id = ANY($1)
`
)

// LoginStreak 是用户连续登录天数与本年度登录天数。
// CurrentDays 在最近一次登录早于昨天时按 0 返回；AnnualDays 在最近一次登录不属于当前年份时按 0 返回。
type LoginStreak struct {
	CurrentDays int32   `json:"current_days"`
	AnnualDays  int32   `json:"annual_days"`
	LastLoginOn *string `json:"last_login_on"`
}

// LoginUpdate 是一次登录天数结算的结果。
type LoginUpdate struct {
	AlreadyRecorded bool
	Days            int32
	AnnualDays      int32
}

// ApplyLogin 在给定事务中更新用户登录天数；同一自然日重复登录返回 AlreadyRecorded。
func ApplyLogin(ctx context.Context, dh db.Handle, userID int64) (*LoginUpdate, *errs.Error) {
	if userID <= 0 {
		return nil, errs.BadRequestError().AppendDetails("用户 ID 格式错误")
	}

	var one int
	if err := dh.QueryRow(ctx, lockUserForLoginStreakSQL, userID).Scan(&one); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errs.NotFoundError().AppendDetails("用户不存在")
		}
		return nil, errs.CreatePGError(err, "登录天数", "Failed to lock user for daily login")
	}
	if _, err := dh.Exec(ctx, ensureLoginStreakRowSQL, userID); err != nil {
		return nil, errs.CreatePGError(err, "登录天数", "Failed to initialize user login streak")
	}

	var (
		current int32
		annual  int32
		last    null.Time
	)
	if err := dh.QueryRow(ctx, lockLoginStreakSQL, userID).Scan(&current, &annual, &last); err != nil {
		return nil, errs.CreatePGError(err, "登录天数", "Failed to lock user login streak")
	}

	today := loginDate(time.Now())
	var lastDate *time.Time
	if last.Valid {
		normalized := loginDate(last.Time)
		lastDate = &normalized
	}

	if lastDate != nil && lastDate.Equal(today) {
		return &LoginUpdate{
			AlreadyRecorded: true,
			Days:            effectiveLoginStreak(current, lastDate, today),
			AnnualDays:      effectiveAnnualLoginDays(annual, lastDate, today),
		}, nil
	}

	newStreak := int32(1)
	if lastDate != nil && lastDate.Equal(today.AddDate(0, 0, -1)) {
		newStreak = current + 1
	}
	newAnnual := nextAnnualLoginDays(annual, lastDate, today)
	if _, err := dh.Exec(ctx, updateLoginStreakSQL, userID, newStreak, newAnnual, today); err != nil {
		return nil, errs.CreatePGError(err, "登录天数", "Failed to update user login streak")
	}

	return &LoginUpdate{
		Days:       newStreak,
		AnnualDays: newAnnual,
	}, nil
}

// GetLoginStreak 返回用户的登录天数；没有登录记录时返回零值。
func GetLoginStreak(ctx context.Context, userID int64) (*LoginStreak, *errs.Error) {
	if userID <= 0 {
		return nil, errs.BadRequestError().AppendDetails("用户 ID 格式错误")
	}

	var (
		current int32
		annual  int32
		last    null.Time
	)
	err := db.R.QueryRow(ctx, getLoginStreakSQL, userID).Scan(&current, &annual, &last)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return &LoginStreak{}, nil
		}
		return nil, errs.CreatePGError(err, "登录天数", "Failed to get user login streak")
	}
	return buildLoginStreak(current, annual, last, loginDate(time.Now())), nil
}

// GetLoginStreaks 批量返回用户的登录天数；没有登录记录的用户返回零值。
func GetLoginStreaks(ctx context.Context, userIDs []int64) (map[int64]*LoginStreak, *errs.Error) {
	result := make(map[int64]*LoginStreak, len(userIDs))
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
		result[id] = &LoginStreak{}
		unique = append(unique, id)
	}
	if len(unique) == 0 {
		return result, nil
	}

	rows, err := db.R.Query(ctx, getLoginStreaksSQL, unique)
	if err != nil {
		return nil, errs.CreatePGError(err, "登录天数", "Failed to list user login streaks")
	}
	defer rows.Close()

	today := loginDate(time.Now())
	for rows.Next() {
		var (
			userID  int64
			current int32
			annual  int32
			last    null.Time
		)
		if err := rows.Scan(&userID, &current, &annual, &last); err != nil {
			return nil, errs.CreatePGError(err, "登录天数", "Failed to scan user login streak")
		}
		result[userID] = buildLoginStreak(current, annual, last, today)
	}
	if err := rows.Err(); err != nil {
		return nil, errs.CreatePGError(err, "登录天数", "Failed to iterate user login streaks")
	}
	return result, nil
}

// loginDate 把时间转换为北京时间当天对应的日期（UTC 零点，便于与 DATE 列比较）。
func loginDate(t time.Time) time.Time {
	year, month, day := t.In(loginZone).Date()
	return time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
}

// effectiveLoginStreak 在最近一次登录早于昨天时把连续天数视为已中断。
func effectiveLoginStreak(stored int32, last *time.Time, today time.Time) int32 {
	if last == nil || stored <= 0 {
		return 0
	}
	lastDate := loginDate(*last)
	if lastDate.Equal(today) || lastDate.Equal(today.AddDate(0, 0, -1)) {
		return stored
	}
	return 0
}

// effectiveAnnualLoginDays 在最近一次登录不属于当前年份时把年度登录天数视为 0。
func effectiveAnnualLoginDays(stored int32, last *time.Time, today time.Time) int32 {
	if last == nil || stored <= 0 {
		return 0
	}
	if loginDate(*last).Year() != today.Year() {
		return 0
	}
	return stored
}

// nextAnnualLoginDays 返回登录后的本年度登录天数；跨年后重新从 1 开始。
func nextAnnualLoginDays(stored int32, last *time.Time, today time.Time) int32 {
	if last == nil || loginDate(*last).Year() != today.Year() {
		return 1
	}
	return stored + 1
}

func buildLoginStreak(current, annual int32, last null.Time, today time.Time) *LoginStreak {
	var lastDate *time.Time
	if last.Valid {
		normalized := loginDate(last.Time)
		lastDate = &normalized
	}

	streak := &LoginStreak{
		CurrentDays: effectiveLoginStreak(current, lastDate, today),
		AnnualDays:  effectiveAnnualLoginDays(annual, lastDate, today),
	}
	if lastDate != nil {
		formatted := lastDate.Format(time.DateOnly)
		streak.LastLoginOn = &formatted
	}
	return streak
}
