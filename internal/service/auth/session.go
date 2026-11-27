package auth

import (
	"context"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	"fdfz-student-id/internal/platform/cfg"
	"fdfz-student-id/internal/platform/db"
)

const maxLastUserAgentBytes = 512

// ---------------------------------------------------------------------------
// 创建会话
// ---------------------------------------------------------------------------

// createSessionSQL 写入用户会话，并由数据库回填 uuid、创建/更新时间。
const createSessionSQL = `
INSERT INTO user_sessions (
    user_id, session_token_hash, is_temporary, expires_at, last_ip, last_user_agent
) VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id, created_at, updated_at
`

// CreateSession 在 user_sessions 表创建用户会话，并把数据库生成的时间戳回写到 s。
func CreateSession(ctx context.Context, s *model.UserSession) *errs.Error {
	err := db.R.QueryRow(ctx, createSessionSQL,
		s.UserID,
		s.SessionTokenHash,
		s.IsTemporary,
		s.ExpiresAt,
		s.LastIP,
		s.LastUserAgent,
	).Scan(
		&s.UUID,
		&s.CreatedAt,
		&s.UpdatedAt,
	)
	if err != nil {
		return errs.CreatePGError(err, "用户会话", "Failed to create session")
	}
	return nil
}

// ---------------------------------------------------------------------------
// 获取会话
// ---------------------------------------------------------------------------

// getSessionByUUIDSQL 按 uuid 查询会话，包含已过期与已撤销的记录。
const getSessionByUUIDSQL = `
SELECT id, user_id, session_token_hash, is_temporary,
    created_at, updated_at, expires_at, last_used_at, revoked_at,
    host(last_ip) AS last_ip, last_user_agent
FROM user_sessions
WHERE id = $1
`

// getSessionByTokenHashSQL 按会话令牌哈希查询仍有效（未撤销且未过期）的会话。
const getSessionByTokenHashSQL = `
SELECT id, user_id, session_token_hash, is_temporary,
    created_at, updated_at, expires_at, last_used_at, revoked_at,
    host(last_ip) AS last_ip, last_user_agent
FROM user_sessions
WHERE session_token_hash = $1 AND revoked_at IS NULL AND expires_at > now()
`

// GetSessionByUUID 按会话 uuid 查询用户会话（包含已过期与已撤销的记录）。
// 记录不存在时返回 (nil, nil)。
func GetSessionByUUID(
	ctx context.Context,
	id uuid.UUID,
) (*model.UserSession, *errs.Error) {
	var s model.UserSession
	err := db.R.QueryRow(ctx, getSessionByUUIDSQL, id).Scan(
		&s.UUID,
		&s.UserID,
		&s.SessionTokenHash,
		&s.IsTemporary,
		&s.CreatedAt,
		&s.UpdatedAt,
		&s.ExpiresAt,
		&s.LastUsedAt,
		&s.RevokedAt,
		&s.LastIP,
		&s.LastUserAgent,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, errs.CreatePGError(err, "用户会话", "Failed to get session by uuid")
	}
	return &s, nil
}

// GetSessionByTokenHash 按会话令牌哈希查询仍有效的用户会话，用于刷新访问令牌。
// 默认只返回未撤销且未过期的会话；记录不存在、已撤销或已过期时返回 (nil, nil)。
func GetSessionByTokenHash(
	ctx context.Context,
	tokenHash string,
) (*model.UserSession, *errs.Error) {
	var s model.UserSession
	err := db.R.QueryRow(ctx, getSessionByTokenHashSQL, tokenHash).Scan(
		&s.UUID,
		&s.UserID,
		&s.SessionTokenHash,
		&s.IsTemporary,
		&s.CreatedAt,
		&s.UpdatedAt,
		&s.ExpiresAt,
		&s.LastUsedAt,
		&s.RevokedAt,
		&s.LastIP,
		&s.LastUserAgent,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, errs.CreatePGError(err, "用户会话", "Failed to get session by session token hash")
	}
	return &s, nil
}

// ---------------------------------------------------------------------------
// 列出用户的有效会话
// ---------------------------------------------------------------------------

// listUserSessionsSQL 列出用户当前有效的会话，最近使用的排在前面。
const listUserSessionsSQL = `
SELECT id, user_id, session_token_hash, is_temporary,
    created_at, updated_at, expires_at, last_used_at, revoked_at,
    host(last_ip) AS last_ip, last_user_agent
FROM user_sessions
WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()
ORDER BY last_used_at DESC NULLS LAST, created_at DESC
`

// ListUserSessions 列出指定用户所有未撤销且未过期的会话。
func ListUserSessions(
	ctx context.Context,
	userID int64,
) ([]*model.UserSession, *errs.Error) {
	rows, err := db.R.Query(ctx, listUserSessionsSQL, userID)
	if err != nil {
		return nil, errs.CreatePGError(err, "用户会话", "Failed to list sessions")
	}
	defer rows.Close()

	var sessions []*model.UserSession
	for rows.Next() {
		var s model.UserSession
		if err := rows.Scan(
			&s.UUID,
			&s.UserID,
			&s.SessionTokenHash,
			&s.IsTemporary,
			&s.CreatedAt,
			&s.UpdatedAt,
			&s.ExpiresAt,
			&s.LastUsedAt,
			&s.RevokedAt,
			&s.LastIP,
			&s.LastUserAgent,
		); err != nil {
			return nil, errs.CreatePGError(err, "用户会话", "Failed to scan session")
		}
		sessions = append(sessions, &s)
	}
	if err := rows.Err(); err != nil {
		return nil, errs.CreatePGError(err, "用户会话", "Failed to list sessions")
	}
	return sessions, nil
}

// ---------------------------------------------------------------------------
// 更新会话
// ---------------------------------------------------------------------------

// clientInfo 返回客户端 IP 与按数据库列长度截断（不截断半个 UTF-8 字符）的 User-Agent。
func clientInfo(c *gin.Context) (lastUserAgent, clientIP string) {
	lastUserAgent = c.Request.UserAgent()
	if len(lastUserAgent) > maxLastUserAgentBytes {
		maxBytes := maxLastUserAgentBytes
		for maxBytes > 0 && !utf8.RuneStart(lastUserAgent[maxBytes]) {
			maxBytes--
		}
		lastUserAgent = lastUserAgent[:maxBytes]
	}
	return lastUserAgent, c.ClientIP()
}

// updateSessionClientSQL 刷新最近使用时间、客户端信息与过期时间，不轮换会话令牌。
// 注意：只有非临时会话会把 expires_at 续期到新的过期时间，临时会话保持原过期时间。
const updateSessionClientSQL = `
UPDATE user_sessions
SET last_used_at = now(),
    session_token_hash = $2,
    last_ip = $3,
    last_user_agent = $4,
    expires_at = CASE
        WHEN is_temporary = false THEN $5
        ELSE expires_at
    END
WHERE id = $1 AND revoked_at IS NULL
RETURNING expires_at
`

// UpdateSessionClient 刷新会话的令牌哈希、最近使用时间、IP 与 UA，并返回会话新的过期时间。
// 登录完成时调用：传入的哈希与刚写入值相同，不产生轮换。
func UpdateSessionClient(
	c *gin.Context,
	id uuid.UUID,
	sessionTokenHash string,
) (time.Time, *errs.Error) {
	lastUserAgent, clientIP := clientInfo(c)

	var expiresAt time.Time
	err := db.R.QueryRow(c.Request.Context(), updateSessionClientSQL, id, sessionTokenHash, clientIP, lastUserAgent, time.Now().Add(cfg.C.PermSessionTokenTTL)).Scan(&expiresAt)
	if err != nil {
		return expiresAt, errs.CreatePGError(err, "用户会话", "Failed to update session")
	}
	return expiresAt, nil
}

// rotateSessionClientSQL 轮换会话令牌哈希，WHERE 同时匹配旧哈希，并发刷新时只有一个请求成功。
const rotateSessionClientSQL = `
UPDATE user_sessions
SET last_used_at = now(),
    session_token_hash = $2,
    last_ip = $3,
    last_user_agent = $4,
    expires_at = CASE
        WHEN is_temporary = false THEN $5
        ELSE expires_at
    END
WHERE id = $1 AND session_token_hash = $6 AND revoked_at IS NULL
RETURNING expires_at
`

// RotateSessionClient 用旧令牌哈希做条件轮换；旧哈希已被并发换走时返回 invalid_token。
func RotateSessionClient(
	c *gin.Context,
	id uuid.UUID,
	oldSessionTokenHash string,
	newSessionTokenHash string,
) (time.Time, *errs.Error) {
	lastUserAgent, clientIP := clientInfo(c)

	var expiresAt time.Time
	err := db.R.QueryRow(c.Request.Context(), rotateSessionClientSQL,
		id, newSessionTokenHash, clientIP, lastUserAgent,
		time.Now().Add(cfg.C.PermSessionTokenTTL), oldSessionTokenHash,
	).Scan(&expiresAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return expiresAt, errs.InvalidTokenError().AppendDetails("会话令牌已失效，请重新登录")
		}
		return expiresAt, errs.CreatePGError(err, "用户会话", "Failed to rotate session")
	}
	return expiresAt, nil
}

// ---------------------------------------------------------------------------
// 撤销会话
// ---------------------------------------------------------------------------

// revokeSessionSQL 把单个会话标记为已撤销，返回其令牌哈希。
const revokeSessionSQL = `
UPDATE user_sessions
SET revoked_at = now()
WHERE id = $1 AND revoked_at IS NULL
RETURNING session_token_hash
`

// RevokeSession 撤销指定会话（登出）。
// 会话已撤销或不存在时视为成功，保证登出幂等。
func RevokeSession(ctx context.Context, id uuid.UUID) *errs.Error {
	var tokenHash string
	err := db.R.QueryRow(ctx, revokeSessionSQL, id).Scan(&tokenHash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return errs.CreatePGError(err, "用户会话", "Failed to revoke session")
	}
	return nil
}

// revokeAllUserSessionsSQL 撤销用户全部未撤销会话，返回被撤销会话的 uuid 与令牌哈希。
const revokeAllUserSessionsSQL = `
UPDATE user_sessions
SET revoked_at = now()
WHERE user_id = $1 AND revoked_at IS NULL
RETURNING id, session_token_hash
`

// RevokeAllUserSessions 撤销指定用户的全部有效会话（改密、注销等场景）。
func RevokeAllUserSessions(ctx context.Context, userID int64) *errs.Error {
	rows, err := db.R.Query(ctx, revokeAllUserSessionsSQL, userID)
	if err != nil {
		return errs.CreatePGError(err, "用户会话", "Failed to revoke sessions")
	}
	defer rows.Close()

	for rows.Next() {
		var id uuid.UUID
		var tokenHash string
		if err := rows.Scan(&id, &tokenHash); err != nil {
			return errs.CreatePGError(err, "用户会话", "Failed to scan revoked session")
		}
	}
	if err := rows.Err(); err != nil {
		return errs.CreatePGError(err, "用户会话", "Failed to revoke sessions")
	}
	return nil
}

// revokeOtherUserSessionsSQL 撤销用户除指定会话外的其他未撤销会话。
const revokeOtherUserSessionsSQL = `
UPDATE user_sessions
SET revoked_at = now()
WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL
`

// RevokeOtherUserSessions 撤销用户除 keepSessionID 外的其他会话（修改密码后保留当前会话）。
func RevokeOtherUserSessions(ctx context.Context, userID int64, keepSessionID uuid.UUID) *errs.Error {
	if _, err := db.R.Exec(ctx, revokeOtherUserSessionsSQL, userID, keepSessionID); err != nil {
		return errs.CreatePGError(err, "用户会话", "Failed to revoke other sessions")
	}
	return nil
}

// ---------------------------------------------------------------------------
// 删除会话
// ---------------------------------------------------------------------------

// deleteSessionSQL 物理删除指定会话。
const deleteSessionSQL = `
DELETE FROM user_sessions
WHERE id = $1
`

// DeleteSession 物理删除会话，仅用于登录流程失败时回滚刚创建的会话。
func DeleteSession(ctx context.Context, id uuid.UUID) *errs.Error {
	if _, err := db.R.Exec(ctx, deleteSessionSQL, id); err != nil {
		return errs.CreatePGError(err, "用户会话", "Failed to delete session")
	}
	return nil
}

// ---------------------------------------------------------------------------
// 清理过期 / 已撤销的会话
// ---------------------------------------------------------------------------

// deleteStaleSessionsSQL 删除过期或撤销超过 30 天的会话记录。
const deleteStaleSessionsSQL = `
DELETE FROM user_sessions
WHERE (expires_at < now() - interval '30 days')
   OR (revoked_at IS NOT NULL AND revoked_at < now() - interval '30 days')
`

// DeleteStaleSessions 清理过期或撤销超过 30 天的会话记录，返回删除行数；由每日定时任务调用。
func DeleteStaleSessions(ctx context.Context) (int64, *errs.Error) {
	tag, err := db.R.Exec(ctx, deleteStaleSessionsSQL)
	if err != nil {
		return 0, errs.CreatePGError(err, "用户会话", "Failed to delete stale sessions")
	}
	return tag.RowsAffected(), nil
}
