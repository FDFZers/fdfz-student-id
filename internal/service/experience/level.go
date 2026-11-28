package experience

import "math"

// levelThresholds 保存 1..MaxLevel 的累计经验门槛，下标 0 对应 1 级。
// T(n) = round10(75 * (n-1)^1.8)，即四舍五入到 10 的整数倍。
var levelThresholds = buildLevelThresholds()

func buildLevelThresholds() []int64 {
	thresholds := make([]int64, MaxLevel)
	for level := 1; level <= MaxLevel; level++ {
		thresholds[level-1] = roundToTen(75 * math.Pow(float64(level-1), 1.8))
	}
	return thresholds
}

func roundToTen(value float64) int64 {
	return int64(math.Round(value/10) * 10)
}

// Levels 返回全部等级门槛，供前端渲染等级表。
func Levels() []LevelThreshold {
	levels := make([]LevelThreshold, 0, MaxLevel)
	for index, threshold := range levelThresholds {
		levels = append(levels, LevelThreshold{
			Level:     index + 1,
			Threshold: threshold,
		})
	}
	return levels
}

// LevelForExperience 返回经验对应的等级；满级后不再继续提升。
func LevelForExperience(experience int64) int {
	level := 1
	for next := 2; next <= MaxLevel; next++ {
		if experience < levelThresholds[next-1] {
			break
		}
		level = next
	}
	return level
}

// buildLevelInfo 把经验换算为对外的等级信息。
func buildLevelInfo(experience int64) *LevelInfo {
	return &LevelInfo{
		Experience: experience,
		Level:      LevelForExperience(experience),
	}
}
