BEGIN;

-- =============================================
-- 工单权限
-- 单数 ticket.* 作用于自己的工单；复数 tickets.* 作用于全部工单。
-- =============================================
DO
$$
    DECLARE
        core_app_id  BIGINT;
        user_role_id BIGINT;
    BEGIN
        SELECT id
        INTO core_app_id
        FROM apps
        WHERE lower(namespace) = 'student_id'
          AND deleted_at IS NULL;

        IF core_app_id IS NULL THEN
            RAISE EXCEPTION '核心应用（namespace=student_id）不存在，无法初始化工单权限';
        END IF;

        SELECT id
        INTO user_role_id
        FROM roles
        WHERE app_id = core_app_id
          AND name = 'user';

        IF user_role_id IS NULL THEN
            RAISE EXCEPTION '内置用户组 user 不存在，无法初始化工单权限';
        END IF;

        -- -------------------------------------
        -- 权限定义
        -- -------------------------------------
        INSERT INTO permission_defs (app_id, value, description, requestable)
        VALUES
            (core_app_id, 'ticket.read', '查看自己的工单', false),
            (core_app_id, 'ticket.write', '创建、回复、关闭或重开自己的工单', false),
            (core_app_id, 'tickets.list', '查看全部工单列表', false),
            (core_app_id, 'tickets.read', '查看任意工单', false),
            (core_app_id, 'tickets.write', '回复、关闭或重开任意工单', false),
            (core_app_id, 'tickets.lock', '锁定或解锁工单', false)
        ON CONFLICT (app_id, value) DO NOTHING;

        -- -------------------------------------
        -- 权限继承
        -- -------------------------------------
        INSERT INTO permission_implies (permission_id, implied_permission_id)
        SELECT def.id, implied.id
        FROM permission_defs def
                 JOIN permission_defs implied
                      ON implied.app_id = def.app_id
        WHERE def.app_id = core_app_id
          AND (def.value, implied.value) IN (
              ('ticket.write', 'ticket.read'),
              ('tickets.list', 'tickets.read'),
              ('tickets.write', 'tickets.list'),
              ('tickets.write', 'tickets.read'),
              ('tickets.lock', 'tickets.read'),
              ('tickets.lock', 'tickets.list')
          )
        ON CONFLICT (permission_id, implied_permission_id) DO NOTHING;

        -- -------------------------------------
        -- user 角色：自己的工单读写
        -- admin 角色持有 student_id:**，自动覆盖全部工单权限。
        -- -------------------------------------
        INSERT INTO role_permissions (role_id, permission)
        VALUES (user_role_id, 'student_id:ticket.**')
        ON CONFLICT (role_id, permission) DO NOTHING;
    END
$$;

COMMIT;
