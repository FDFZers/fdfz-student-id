package experience

import (
	"context"
	"fmt"
	"time"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/platform/db"
)

// TryAcquireGrantRateLimit 对应用增加经验做固定窗口限流，超限返回 429。
// 计数键按分钟分桶，TTL 2 分钟，避免 Redis 键长期堆积。
func TryAcquireGrantRateLimit(ctx context.Context, appID, userID int64) *errs.Error {
	minute := time.Now().Unix() / 60
	checks := []struct {
		key   string
		limit int64
	}{
		{
			key:   fmt.Sprintf("student_id:experience:rate:app:%d:%d", appID, minute),
			limit: grantRateLimitPerApp,
		},
		{
			key:   fmt.Sprintf("student_id:experience:rate:app:%d:user:%d:%d", appID, userID, minute),
			limit: grantRateLimitPerAppUser,
		},
	}

	for _, check := range checks {
		count, err := db.R.Incr(ctx, check.key).Result()
		if err != nil {
			return errs.CreateAndLogInternalError(err, "Failed to acquire experience rate limit").AppendDetails("Redis 错误")
		}
		if count == 1 {
			if err := db.R.Expire(ctx, check.key, 2*time.Minute).Err(); err != nil {
				return errs.CreateAndLogInternalError(err, "Failed to expire experience rate limit").AppendDetails("Redis 错误")
			}
		}
		if count > check.limit {
			return errs.RateLimitExceededError().AppendDetails("请求过于频繁，请稍后再试").Seal()
		}
	}
	return nil
}
