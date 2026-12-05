BEGIN;

-- =============================================
-- FFHub File Store 权限
--
-- 单数 file.* 操作用户自己的文件；复数 files.* 操作他人/全局文件。
-- files.read.allowed 授予 user 角色，但 requestable=false，因此 OAuth 应用无法申请，
-- 只能由第一方 user token 按可见性读取他人 public 文件。
-- =============================================
DO
$$
    DECLARE
        core_app_id BIGINT;
        user_role_id BIGINT;
    BEGIN
        SELECT id
        INTO core_app_id
        FROM apps
        WHERE lower(namespace) = 'student_id'
          AND deleted_at IS NULL;

        IF core_app_id IS NULL THEN
            RAISE EXCEPTION '核心应用（namespace=student_id）不存在，无法初始化 filestore 权限';
        END IF;

        SELECT id
        INTO user_role_id
        FROM roles
        WHERE app_id = core_app_id
          AND name = 'user';

        IF user_role_id IS NULL THEN
            RAISE EXCEPTION '内置用户组 user 不存在，无法初始化 filestore 权限';
        END IF;

        -- -------------------------------------
        -- 权限定义
        -- -------------------------------------
        INSERT INTO permission_defs (app_id, value, description, requestable)
        VALUES
            (core_app_id, 'filestore.file.read', '读取你上传的文件', true),
            (core_app_id, 'filestore.file.update', '修改你上传文件的名称、描述和可见性', true),
            (core_app_id, 'filestore.file.upload', '以你的身份上传文件', true),
            (core_app_id, 'filestore.file.delete', '删除你上传的文件', true),
            (core_app_id, 'filestore.files.read.allowed', '按可见性读取他人公开的文件（仅第一方）', false),
            (core_app_id, 'filestore.files.read', '无视可见性读取任意文件', false),
            (core_app_id, 'filestore.files.list', '列出全部文件', false),
            (core_app_id, 'filestore.files.update', '修改任意文件元数据', false)
        ON CONFLICT (app_id, value) DO NOTHING;

        -- -------------------------------------
        -- 权限继承
        -- 只写入直接边，传递闭包由运行时展开。
        -- -------------------------------------
        INSERT INTO permission_implies (permission_id, implied_permission_id)
        SELECT def.id, implied.id
        FROM permission_defs def
                 JOIN permission_defs implied
                      ON implied.app_id = def.app_id
        WHERE def.app_id = core_app_id
          AND (def.value, implied.value) IN (
              ('filestore.files.read', 'filestore.files.read.allowed'),
              ('filestore.files.update', 'filestore.files.read'),
              ('filestore.files.update', 'filestore.files.list')
          )
        ON CONFLICT (permission_id, implied_permission_id) DO NOTHING;

        -- -------------------------------------
        -- user 角色：自己的读写传删 + 按可见性读他人 public
        -- admin 角色持有 student_id:**，会自动覆盖新增权限。
        -- -------------------------------------
        INSERT INTO role_permissions (role_id, permission)
        VALUES
            (user_role_id, 'student_id:filestore.file.read'),
            (user_role_id, 'student_id:filestore.file.update'),
            (user_role_id, 'student_id:filestore.file.upload'),
            (user_role_id, 'student_id:filestore.file.delete'),
            (user_role_id, 'student_id:filestore.files.read.allowed')
        ON CONFLICT (role_id, permission) DO NOTHING;
    END
$$;

COMMIT;
