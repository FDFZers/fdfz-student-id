BEGIN;

-- =============================================
-- 用户名功能
--   user_username_changes：自助改名历史，用于 365 天 2 次配额与曾用名查询
--   user.username.read.history：读取个人曾用名，OAuth 应用可申请
--   users.username.read.history：读取他人曾用名，仅管理端使用
--   users.profile.update.username：修改他人用户名，仅管理端使用
-- 普通用户组通过 user.**、admin 组通过 student_id:** 自动获得对应权限。
-- =============================================
CREATE TABLE user_username_changes
(
    id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id      BIGINT      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    old_username VARCHAR(32) NOT NULL,
    new_username VARCHAR(32) NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT chk_user_username_changes_changed
        CHECK (old_username <> new_username)
);

CREATE INDEX idx_user_username_changes_user_created_at
    ON user_username_changes (user_id, created_at);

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
            RAISE EXCEPTION '核心应用（namespace=student_id）不存在，无法初始化用户名相关权限';
        END IF;

        INSERT INTO permission_defs (app_id, value, description, requestable)
        VALUES
            (core_app_id, 'user.username.read.history', '读取个人曾用用户名', true),
            (core_app_id, 'users.username.read.history', '读取他人曾用用户名', false),
            (core_app_id, 'users.profile.update.username', '修改他人用户名', false)
        ON CONFLICT (app_id, value) DO UPDATE
            SET description = EXCLUDED.description,
                requestable = EXCLUDED.requestable;

        -- 基础资料修改不再包含用户名
        UPDATE permission_defs
        SET description = '修改个人昵称等基础资料'
        WHERE app_id = core_app_id
          AND value = 'user.profile.update.basic';

        UPDATE permission_defs
        SET description = '修改他人昵称等基础资料'
        WHERE app_id = core_app_id
          AND value = 'users.profile.update.basic';

        -- 能读取他人曾用名时同时具备读取自己的能力
        INSERT INTO permission_implies (permission_id, implied_permission_id)
        SELECT other_def.id, self_def.id
        FROM permission_defs other_def
                 JOIN permission_defs self_def
                      ON self_def.app_id = other_def.app_id
                          AND self_def.value = 'user.username.read.history'
        WHERE other_def.app_id = core_app_id
          AND other_def.value = 'users.username.read.history'
        ON CONFLICT (permission_id, implied_permission_id) DO NOTHING;
    END
$$;

COMMIT;
