BEGIN;

-- =============================================
-- 在线状态读取权限与可见性：
--   user.presence.read              读取自己的在线状态
--   users.presence.read.allowed     按可见性读取他人在线状态
--   users.presence.read             无视可见性读取他人在线状态
-- 继承：users.presence.read → users.presence.read.allowed → user.presence.read
-- 基础资料权限描述保持 000002 的原文，不再包含在线状态。
-- =============================================
ALTER TABLE users
    ALTER COLUMN visibilities SET DEFAULT '{"real_name":"private","followers":"private","following":"private","presence":"private"}';

UPDATE users
SET visibilities = jsonb_set(visibilities, '{presence}', '"private"'::jsonb, true)
WHERE NOT (visibilities ? 'presence');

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
            RAISE EXCEPTION '核心应用（namespace=student_id）不存在，无法初始化在线状态权限';
        END IF;

        INSERT INTO permission_defs (app_id, value, description, requestable)
        VALUES
            (core_app_id, 'user.presence.read', '读取个人在线状态', true),
            (core_app_id, 'users.presence.read.allowed', '按可见性读取他人在线状态', false),
            (core_app_id, 'users.presence.read', '无视可见性读取他人在线状态', false)
        ON CONFLICT (app_id, value) DO UPDATE
            SET description = EXCLUDED.description;

        -- 读取全部 → 按可见性读取
        INSERT INTO permission_implies (permission_id, implied_permission_id)
        SELECT reader.id, allowed.id
        FROM permission_defs reader
                 JOIN permission_defs allowed
                      ON allowed.app_id = reader.app_id
                          AND allowed.value = 'users.presence.read.allowed'
        WHERE reader.app_id = core_app_id
          AND reader.value = 'users.presence.read'
        ON CONFLICT (permission_id, implied_permission_id) DO NOTHING;

        -- 按可见性读取他人 → 读取自己
        INSERT INTO permission_implies (permission_id, implied_permission_id)
        SELECT allowed.id, self.id
        FROM permission_defs allowed
                 JOIN permission_defs self
                      ON self.app_id = allowed.app_id
                          AND self.value = 'user.presence.read'
        WHERE allowed.app_id = core_app_id
          AND allowed.value = 'users.presence.read.allowed'
        ON CONFLICT (permission_id, implied_permission_id) DO NOTHING;

        -- 普通用户与审核员按可见性读取他人在线状态
        INSERT INTO role_permissions (role_id, permission)
        SELECT r.id, 'student_id:users.presence.read.allowed'
        FROM roles r
        WHERE r.app_id = core_app_id
          AND r.name IN ('user', 'reviewer')
        ON CONFLICT (role_id, permission) DO NOTHING;
    END
$$;

COMMIT;
