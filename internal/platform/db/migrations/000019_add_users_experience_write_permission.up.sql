BEGIN;

-- =============================================
-- 管理员修改用户经验
--   users.experience.write  设置他人总经验，不可被 OAuth 应用申请
--   user_experience_logs.operator_user_id  记录执行修改的管理员
-- 继承：修改经验 → 读取他人等级/经验与经验变动记录，便于操作后核对结果。
-- admin 用户组持有 student_id:**，会自动获得新增权限，无需单独授权。
-- =============================================
ALTER TABLE user_experience_logs
    ADD COLUMN operator_user_id BIGINT DEFAULT NULL REFERENCES users (id) ON DELETE SET NULL;

CREATE INDEX idx_user_experience_logs_operator
    ON user_experience_logs (operator_user_id)
    WHERE operator_user_id IS NOT NULL;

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
            RAISE EXCEPTION '核心应用（namespace=student_id）不存在，无法初始化用户经验修改权限';
        END IF;

        INSERT INTO permission_defs (app_id, value, description, requestable)
        VALUES (core_app_id, 'users.experience.write', '设置他人经验值', false)
        ON CONFLICT (app_id, value) DO UPDATE
            SET description = EXCLUDED.description,
                requestable = EXCLUDED.requestable;

        -- 修改经验 → 读取他人经验信息 / 经验变动记录
        INSERT INTO permission_implies (permission_id, implied_permission_id)
        SELECT writer.id, reader.id
        FROM permission_defs writer
                 JOIN permission_defs reader
                      ON reader.app_id = writer.app_id
                          AND reader.value IN (
                              'users.experience.info.read',
                              'users.experience.log.read'
                          )
        WHERE writer.app_id = core_app_id
          AND writer.value = 'users.experience.write'
        ON CONFLICT (permission_id, implied_permission_id) DO NOTHING;
    END
$$;

COMMIT;
