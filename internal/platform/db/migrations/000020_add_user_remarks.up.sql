BEGIN;

-- =============================================
-- 用户备注名称
--   user_remarks：每个用户可为他人设置一个仅自己可见的备注名称，
--   (owner_user_id, target_user_id) 唯一，且不允许给自己设置备注。
--   user.remark.read/write    个人备注读取/管理
--   users.remark.read/write   管理员读取/管理任意用户的备注
-- 继承：写 → 读；他人 → 个人。
-- admin 用户组持有 student_id:**，普通用户组通过 user.** 获得个人备注权限。
-- =============================================
CREATE TABLE user_remarks
(
    owner_user_id  BIGINT      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    target_user_id BIGINT      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    remark         VARCHAR(32) NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (owner_user_id, target_user_id),
    CONSTRAINT chk_user_remarks_not_self
        CHECK (owner_user_id <> target_user_id),
    CONSTRAINT chk_user_remarks_remark
        CHECK (btrim(remark) <> '')
);

CREATE INDEX idx_user_remarks_target
    ON user_remarks (target_user_id);

CREATE TRIGGER trg_user_remarks_updated_at
    BEFORE UPDATE
    ON user_remarks
    FOR EACH ROW
EXECUTE FUNCTION fn_update_timestamp();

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
            RAISE EXCEPTION '核心应用（namespace=student_id）不存在，无法初始化用户备注权限';
        END IF;

        INSERT INTO permission_defs (app_id, value, description, requestable)
        VALUES
            (core_app_id, 'user.remark.read', '读取个人备注名称', false),
            (core_app_id, 'user.remark.write', '管理个人备注名称', false),
            (core_app_id, 'users.remark.read', '读取他人备注名称', false),
            (core_app_id, 'users.remark.write', '管理他人备注名称', false)
        ON CONFLICT (app_id, value) DO UPDATE
            SET description = EXCLUDED.description,
                requestable = EXCLUDED.requestable;

        -- 写 → 读；管理员 → 个人
        INSERT INTO permission_implies (permission_id, implied_permission_id)
        SELECT def.id, implied.id
        FROM (VALUES
                  ('user.remark.write', 'user.remark.read'),
                  ('users.remark.write', 'users.remark.read'),
                  ('users.remark.read', 'user.remark.read'),
                  ('users.remark.write', 'user.remark.write')
              ) AS pairs(permission, implied)
                 JOIN permission_defs def
                      ON def.app_id = core_app_id AND def.value = pairs.permission
                 JOIN permission_defs implied
                      ON implied.app_id = core_app_id AND implied.value = pairs.implied
        ON CONFLICT (permission_id, implied_permission_id) DO NOTHING;
    END
$$;

COMMIT;
