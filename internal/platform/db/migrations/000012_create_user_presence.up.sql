BEGIN;

-- =============================================
-- 用户在线状态持久化
-- Redis 保存实时心跳；本表只由后台任务每 10 分钟异步落库。
-- last_seen_app_id 记录最后一次心跳来源应用，应用删除后置 NULL。
-- =============================================
CREATE TABLE user_presence
(
    user_id          BIGINT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    last_seen_at     TIMESTAMPTZ NOT NULL,
    last_seen_app_id BIGINT      REFERENCES apps (id) ON DELETE SET NULL,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_user_presence_last_seen_at
    ON user_presence (last_seen_at DESC);

COMMIT;
