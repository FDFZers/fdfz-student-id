package experience

// MaxLevel 是等级上限，等级由总经验按累计门槛换算。
const MaxLevel = 20

const (
	// MaxGrantAmount 是应用单次增加经验的上限，避免一次请求写入过多经验。
	MaxGrantAmount = 100000

	grantRateLimitPerApp     = 600 // 每应用每分钟增加经验请求上限
	grantRateLimitPerAppUser = 60  // 每应用每用户每分钟增加经验请求上限
)

// LevelThreshold 是一级等级门槛。
type LevelThreshold struct {
	Level     int   `json:"level"`
	Threshold int64 `json:"threshold"`
}

// LevelInfo 是用户等级与经验的对外表示，不包含登录信息。
type LevelInfo struct {
	Experience int64 `json:"experience"`
	Level      int   `json:"level"`
}

// SetResult 是管理员设置用户经验的结果：最终等级信息与本次实际变动量。
// Delta 为 0 表示经验值未变化，此时不会写入变动记录。
type SetResult struct {
	LevelInfo
	Delta int64 `json:"delta"`
}

// DailyExperienceGrant 是一次每日登录经验结算的结果。
// Granted 为 false 表示当天已经结算过；Amount 为本次实际发放的经验。
type DailyExperienceGrant struct {
	Granted bool
	Amount  int64
}
