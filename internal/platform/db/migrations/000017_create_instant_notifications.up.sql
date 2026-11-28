BEGIN;

-- =============================================
-- 即时通知 instant_notifications
-- 只保存标题与摘要，没有 Markdown 正文；不进入收件箱。
-- 前端通过读取接口取走并直接弹 toast，读取后记录删除。
-- 来源与应用通知一致：app_id 与 sender_user_id 二选一。
-- =============================================
CREATE TABLE instant_notifications
(
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id        BIGINT       NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    app_id         BIGINT                REFERENCES apps (id) ON DELETE RESTRICT,
    sender_user_id BIGINT                REFERENCES users (id) ON DELETE RESTRICT,
    icon           VARCHAR(64)  NOT NULL DEFAULT '',
    title          VARCHAR(256) NOT NULL,
    description    VARCHAR(256) NOT NULL,
    ext            JSONB        NOT NULL DEFAULT '{}'::jsonb,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT chk_instant_notifications_source
        CHECK ((app_id IS NULL) <> (sender_user_id IS NULL)),
    CONSTRAINT chk_instant_notifications_icon
        CHECK (icon = '' OR icon ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
    CONSTRAINT chk_instant_notifications_ext
        CHECK (jsonb_typeof(ext) = 'object')
);

CREATE INDEX idx_instant_notifications_user_created
    ON instant_notifications (user_id, created_at, id);

CREATE INDEX idx_instant_notifications_created_at
    ON instant_notifications (created_at);

-- notification.read 同时用于读取即时通知。
UPDATE permission_defs
SET description = '查看个人站内与即时通知'
WHERE app_id = (SELECT id FROM apps WHERE lower(namespace) = 'student_id' AND deleted_at IS NULL)
  AND value = 'notification.read';

COMMIT;
