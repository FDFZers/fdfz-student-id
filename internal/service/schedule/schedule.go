package schedule

import (
	"context"
	"log/slog"

	"github.com/robfig/cron/v3"

	authsvc "fdfz-student-id/internal/service/auth"
	notificationsvc "fdfz-student-id/internal/service/notifications"
	oauthsvc "fdfz-student-id/internal/service/oauth"
	presencesvc "fdfz-student-id/internal/service/presence"
	usersvc "fdfz-student-id/internal/service/user"
)

// ScheduleCron 创建 cron 实例并注册全部定时任务；调用方负责启动与停止。
// 注意：任务内使用 context.Background()，不随单个请求取消；清理失败只记录日志。
func ScheduleCron() (*cron.Cron, error) {
	c := cron.New()

	// 每天 02:00 清理过期的鉴权会话
	_, err := c.AddFunc("0 2 * * *", func() {
		_, err := authsvc.DeleteStaleSessions(context.Background())
		if err != nil {
			slog.Error("Failed to delete stale sessions", "error", err.Info)
		}
	})
	if err != nil {
		return nil, err
	}

	// 每天 02:00 清理过期已久的 OAuth 刷新令牌
	_, err = c.AddFunc("0 2 * * *", func() {
		count, err := oauthsvc.DeleteStaleRefreshTokens(context.Background())
		if err != nil {
			slog.Error("Failed to delete stale oauth refresh tokens", "error", err.Info)
			return
		}
		if count > 0 {
			slog.Info("Deleted stale oauth refresh tokens", "refresh_tokens", count)
		}
	})
	if err != nil {
		return nil, err
	}

	// 每 10 分钟清理已到期的用户封禁
	_, err = c.AddFunc("*/10 * * * *", func() {
		_, err := usersvc.CleanupExpiredBans(context.Background())
		if err != nil {
			slog.Error("Failed to cleanup expired bans", "error", err.Info)
		}
	})
	if err != nil {
		return nil, err
	}

	// 每 10 分钟完成已到冷静期的账号注销
	_, err = c.AddFunc("*/10 * * * *", func() {
		count, err := usersvc.FinalizeDueAccountDeletions(context.Background())
		if err != nil {
			slog.Error("Failed to finalize scheduled account deletions", "error", err.Info)
		} else if count > 0 {
			slog.Info("Finalized scheduled account deletions", "count", count)
		}
	})
	if err != nil {
		return nil, err
	}

	// 每 10 分钟把 Redis 中的在线心跳异步落库；间隔不可低于 10 分钟
	_, err = c.AddFunc("*/10 * * * *", func() {
		count, err := presencesvc.FlushDirty(context.Background())
		if err != nil {
			slog.Error("Failed to flush user presence", "error", err.Info)
		} else if count > 0 {
			slog.Info("Flushed user presence", "count", count)
		}
	})
	if err != nil {
		return nil, err
	}

	// 每天 03:00 清理超过 30 天未被前端取走的即时通知
	_, err = c.AddFunc("0 3 * * *", func() {
		count, err := notificationsvc.DeleteStaleInstant(context.Background())
		if err != nil {
			slog.Error("Failed to delete stale instant notifications", "error", err.Info)
		} else if count > 0 {
			slog.Info("Deleted stale instant notifications", "count", count)
		}
	})
	if err != nil {
		return nil, err
	}

	return c, nil
}
