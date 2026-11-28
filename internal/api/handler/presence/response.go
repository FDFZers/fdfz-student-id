package presence

import presencesvc "fdfz-student-id/internal/service/presence"

// presenceWithLoginStreak 在 presence 视图上附带登录天数。
type presenceWithLoginStreak struct {
	UserID int64 `json:"user_id,omitempty"`
	*presencesvc.View
	LoginStreak *presencesvc.LoginStreak `json:"login_streak"`
}
