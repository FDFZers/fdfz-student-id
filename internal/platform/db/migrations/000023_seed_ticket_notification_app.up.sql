BEGIN;

-- =============================================
-- 工单通知来源应用
-- 通知记录通过 app_id 关联该应用，接收方看到的来源名称即 app.name。
-- =============================================
DO
$$
    DECLARE
        admin_user_id BIGINT;
    BEGIN
        SELECT u.id
        INTO admin_user_id
        FROM users u
                 JOIN user_roles ur ON ur.user_id = u.id
                 JOIN roles r ON r.id = ur.role_id
                 JOIN apps a ON a.id = r.app_id
        WHERE lower(a.namespace) = 'student_id'
          AND r.name = 'admin'
          AND u.deleted_at IS NULL
        ORDER BY u.id
        LIMIT 1;

        IF admin_user_id IS NULL THEN
            RAISE EXCEPTION '管理员角色用户不存在，无法创建工单通知来源应用';
        END IF;

        INSERT INTO apps (namespace, owner_user_id, name, description, client_type, status)
        SELECT 'ffhub_ticket', admin_user_id, 'FFHub 工单', '工单系统通知来源', 'confidential', 'active'
        WHERE NOT EXISTS (
            SELECT 1
            FROM apps
            WHERE lower(namespace) = 'ffhub_ticket'
              AND deleted_at IS NULL
        );
    END
$$;

COMMIT;
