BEGIN;

-- =============================================
-- 等级、经验与经验变动记录
--   user_experience：用户总经验；无记录视为 0。
--   user_experience_logs：经验增减流水，只追加不修改。
--   user_login_streak：当前连续登录天数、本年度登录天数与最后登录日期，按北京时间自然日计算。
--   apps.experience_enabled：管理员是否允许该应用增加用户经验，默认关闭；用户仍有有效授权即可调用。
-- =============================================
CREATE TABLE user_experience
(
    user_id    BIGINT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    experience BIGINT      NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT chk_user_experience_experience
        CHECK (experience >= 0)
);

CREATE TRIGGER trg_user_experience_updated_at
    BEFORE UPDATE
    ON user_experience
    FOR EACH ROW
EXECUTE FUNCTION fn_update_timestamp();

CREATE TABLE user_experience_logs
(
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id    BIGINT       NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    app_id     BIGINT                REFERENCES apps (id) ON DELETE SET NULL,
    delta      BIGINT       NOT NULL,
    reason     VARCHAR(128) NOT NULL,
    created_at TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT chk_user_experience_logs_delta
        CHECK (delta <> 0),
    CONSTRAINT chk_user_experience_logs_reason
        CHECK (reason <> '')
);

CREATE INDEX idx_user_experience_logs_user_created
    ON user_experience_logs (user_id, created_at DESC, id DESC);

CREATE TABLE user_login_streak
(
    user_id            BIGINT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    login_streak       INTEGER     NOT NULL DEFAULT 0,
    annual_login_days  INTEGER     NOT NULL DEFAULT 0,
    last_login_on      DATE                 DEFAULT NULL,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT chk_user_login_streak_current
        CHECK (login_streak >= 0),
    CONSTRAINT chk_user_login_streak_annual
        CHECK (annual_login_days >= 0),
    CONSTRAINT chk_user_login_streak_last_login
        CHECK ((login_streak = 0) = (last_login_on IS NULL))
);

CREATE TRIGGER trg_user_login_streak_updated_at
    BEFORE UPDATE
    ON user_login_streak
    FOR EACH ROW
EXECUTE FUNCTION fn_update_timestamp();

ALTER TABLE apps
    ADD COLUMN experience_enabled BOOLEAN NOT NULL DEFAULT FALSE;

-- =============================================
-- 经验读取权限
--   user.experience.amount.read   读取自己的等级与经验总量，可被 OAuth 应用申请
--   users.experience.amount.read  读取他人的等级与经验总量
--   user.experience.log.read      读取自己的经验变动记录，可被 OAuth 应用申请
--   users.experience.log.read     读取他人的经验变动记录
-- 继承：users.* → user.*
-- 普通用户组通过 user.** 自动获得个人权限，另授予他人经验总量读取权限。
-- =============================================
DO
$$
    DECLARE
        core_app_id BIGINT;
    BEGIN
        SELECT id
        INTO core_app_id
        FROM apps
        WHERE lower(namespace) = 'student_id'
          AND deleted_at IS NULL;

        IF core_app_id IS NULL THEN
            RAISE EXCEPTION '核心应用（namespace=student_id）不存在，无法初始化经验读取权限';
        END IF;

        INSERT INTO permission_defs (app_id, value, description, requestable)
        VALUES
            (core_app_id, 'user.experience.amount.read', '读取个人等级与经验总量', true),
            (core_app_id, 'users.experience.amount.read', '读取他人等级与经验总量', false),
            (core_app_id, 'user.experience.log.read', '读取个人经验变动记录', true),
            (core_app_id, 'users.experience.log.read', '读取他人经验变动记录', false)
        ON CONFLICT (app_id, value) DO UPDATE
            SET description = EXCLUDED.description,
                requestable = EXCLUDED.requestable;

        -- 读取他人经验总量 → 读取自己经验总量
        INSERT INTO permission_implies (permission_id, implied_permission_id)
        SELECT other_def.id, self_def.id
        FROM permission_defs other_def
                 JOIN permission_defs self_def
                      ON self_def.app_id = other_def.app_id
                          AND self_def.value = 'user.experience.amount.read'
        WHERE other_def.app_id = core_app_id
          AND other_def.value = 'users.experience.amount.read'
        ON CONFLICT (permission_id, implied_permission_id) DO NOTHING;

        -- 读取他人经验变动记录 → 读取自己经验变动记录
        INSERT INTO permission_implies (permission_id, implied_permission_id)
        SELECT other_def.id, self_def.id
        FROM permission_defs other_def
                 JOIN permission_defs self_def
                      ON self_def.app_id = other_def.app_id
                          AND self_def.value = 'user.experience.log.read'
        WHERE other_def.app_id = core_app_id
          AND other_def.value = 'users.experience.log.read'
        ON CONFLICT (permission_id, implied_permission_id) DO NOTHING;

        INSERT INTO role_permissions (role_id, permission)
        SELECT r.id, 'student_id:users.experience.amount.read'
        FROM roles r
        WHERE r.app_id = core_app_id
          AND r.name IN ('user', 'reviewer')
        ON CONFLICT (role_id, permission) DO NOTHING;
    END
$$;

COMMIT;
