BEGIN;

-- =============================================
-- 统计数据
-- 应用定义统计项（stat_definitions），按用户存当前值（stat_values）；
-- 用户可覆盖可见性、置顶（user_stat_settings）。
-- 数值统一存 NUMERIC(30,6)：整数/小数/时长（秒）/百分比（0..100）。
-- =============================================

CREATE TYPE stat_value_type AS ENUM ('integer', 'decimal', 'duration', 'percent');
CREATE TYPE stat_status AS ENUM ('active', 'archived');
CREATE TYPE stat_visibility AS ENUM ('public', 'friends', 'private');

-- =============================================
-- 统计定义 stat_definitions
-- =============================================
CREATE TABLE stat_definitions
(
    id                 BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    app_id             BIGINT          NOT NULL REFERENCES apps (id) ON DELETE CASCADE,

    key                VARCHAR(32)     NOT NULL, -- 应用内稳定标识，创建后不可修改
    name               VARCHAR(64)     NOT NULL,
    description        VARCHAR(512)    NOT NULL DEFAULT '',
    icon               VARCHAR(64)     NOT NULL DEFAULT '', -- Lucide 图标名，空串由前端兜底
    unit               VARCHAR(16)     NOT NULL DEFAULT '', -- 例如「题」「天」；duration/percent 不使用

    value_type         stat_value_type NOT NULL DEFAULT 'integer',
    decimals           SMALLINT        NOT NULL DEFAULT 0,

    sort_order         INTEGER         NOT NULL DEFAULT 0,
    default_visibility stat_visibility NOT NULL DEFAULT 'public',
    user_configurable  BOOLEAN         NOT NULL DEFAULT TRUE, -- 用户是否可改可见性
    allow_pin          BOOLEAN         NOT NULL DEFAULT TRUE, -- 用户是否可置顶
    status             stat_status     NOT NULL DEFAULT 'active',

    created_by         BIGINT          REFERENCES users (id) ON DELETE SET NULL,
    created_at         TIMESTAMPTZ     NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ     NOT NULL DEFAULT now(),
    deleted_at         TIMESTAMPTZ              DEFAULT NULL,

    CONSTRAINT chk_stat_definitions_key
        CHECK (key ~ '^[a-z][a-z0-9_]{1,31}$'),
    CONSTRAINT chk_stat_definitions_icon
        CHECK (icon = '' OR icon ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
    CONSTRAINT chk_stat_definitions_decimals
        CHECK (decimals BETWEEN 0 AND 6),
    CONSTRAINT chk_stat_definitions_sort_order
        CHECK (sort_order >= 0)
);

CREATE UNIQUE INDEX uq_stat_definitions_app_key
    ON stat_definitions (app_id, lower(key))
    WHERE deleted_at IS NULL;

CREATE INDEX idx_stat_definitions_app_order
    ON stat_definitions (app_id, sort_order, id)
    WHERE deleted_at IS NULL;

CREATE TRIGGER trg_stat_definitions_updated_at
    BEFORE UPDATE
    ON stat_definitions
    FOR EACH ROW
EXECUTE FUNCTION fn_update_timestamp();

-- =============================================
-- 统计值 stat_values
-- 一个用户一个统计项只有一条当前值；updated_by_app_id 仅记录最后写入应用。
-- =============================================
CREATE TABLE stat_values
(
    user_id           BIGINT        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    definition_id     BIGINT        NOT NULL REFERENCES stat_definitions (id) ON DELETE CASCADE,
    value             NUMERIC(30,6) NOT NULL,
    updated_by_app_id BIGINT        REFERENCES apps (id) ON DELETE SET NULL,

    created_at        TIMESTAMPTZ   NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ   NOT NULL DEFAULT now(),

    PRIMARY KEY (user_id, definition_id),
    CONSTRAINT chk_stat_values_range
        CHECK (value BETWEEN -1000000000000000 AND 1000000000000000)
);

CREATE INDEX idx_stat_values_definition
    ON stat_values (definition_id, updated_at DESC);

CREATE TRIGGER trg_stat_values_updated_at
    BEFORE UPDATE
    ON stat_values
    FOR EACH ROW
EXECUTE FUNCTION fn_update_timestamp();

-- =============================================
-- 用户展示设置 user_stat_settings
-- visibility 为 NULL 表示沿用定义默认值；置顶位置 0..5 且同一用户唯一，天然限制最多 6 个。
-- =============================================
CREATE TABLE user_stat_settings
(
    user_id       BIGINT          NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    definition_id BIGINT          NOT NULL REFERENCES stat_definitions (id) ON DELETE CASCADE,

    visibility    stat_visibility          DEFAULT NULL,
    pinned        BOOLEAN         NOT NULL DEFAULT FALSE,
    pin_position  SMALLINT                 DEFAULT NULL,

    created_at    TIMESTAMPTZ     NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ     NOT NULL DEFAULT now(),

    PRIMARY KEY (user_id, definition_id),
    CONSTRAINT chk_user_stat_settings_pin
        CHECK ((pinned AND pin_position BETWEEN 0 AND 5)
            OR (NOT pinned AND pin_position IS NULL))
);

CREATE UNIQUE INDEX uq_user_stat_settings_pin_position
    ON user_stat_settings (user_id, pin_position)
    WHERE pinned;

CREATE TRIGGER trg_user_stat_settings_updated_at
    BEFORE UPDATE
    ON user_stat_settings
    FOR EACH ROW
EXECUTE FUNCTION fn_update_timestamp();

-- =============================================
-- 统计数据权限定义、继承与内置用户组授权
--   user.stats.read               读取个人统计数据（唯一允许 OAuth 应用申请的统计权限）
--   user.stats.write              管理个人统计展示（置顶、可见性），继承 user.stats.read
--   users.stats.read.allowed      按可见性读取他人统计数据（含 app 拥有者）
--   users.stats.read              无视可见性读取他人统计数据（管理员）
-- admin 用户组持有 student_id:**，会自动获得新增权限。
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
            RAISE EXCEPTION '核心应用（namespace=student_id）不存在，无法初始化统计数据权限';
        END IF;

        -- -------------------------------------
        -- 权限定义
        -- -------------------------------------
        INSERT INTO permission_defs (app_id, value, description, requestable)
        VALUES
            (core_app_id, 'user.stats.read', '读取个人统计数据', true),
            (core_app_id, 'user.stats.write', '管理个人统计展示（置顶、可见性）', false),
            (core_app_id, 'users.stats.read.allowed', '按可见性读取他人统计数据', false),
            (core_app_id, 'users.stats.read', '无视可见性读取他人统计数据', false)
        ON CONFLICT (app_id, value) DO NOTHING;

        -- -------------------------------------
        -- 权限继承：管理个人统计展示 → 读取个人统计数据
        -- -------------------------------------
        INSERT INTO permission_implies (permission_id, implied_permission_id)
        SELECT writer.id, reader.id
        FROM permission_defs writer
                 JOIN permission_defs reader
                      ON reader.app_id = writer.app_id
                          AND reader.value = 'user.stats.read'
        WHERE writer.app_id = core_app_id
          AND writer.value = 'user.stats.write'
        ON CONFLICT (permission_id, implied_permission_id) DO NOTHING;

        -- -------------------------------------
        -- 权限继承：管理员读 → 按可见性读他人 → 读自己
        -- 有了这两条边，代码只需要检查单个权限，不需要再手工取并集。
        -- -------------------------------------
        INSERT INTO permission_implies (permission_id, implied_permission_id)
        SELECT writer.id, reader.id
        FROM permission_defs writer
                 JOIN permission_defs reader
                      ON reader.app_id = writer.app_id
        WHERE writer.app_id = core_app_id
          AND (
            (writer.value = 'users.stats.read' AND reader.value = 'users.stats.read.allowed')
                OR (writer.value = 'users.stats.read.allowed' AND reader.value = 'user.stats.read')
            )
        ON CONFLICT (permission_id, implied_permission_id) DO NOTHING;

        -- -------------------------------------
        -- 普通用户与审核员可查看他人统计（仍受可见性与 app 拥有者规则约束）
        -- -------------------------------------
        INSERT INTO role_permissions (role_id, permission)
        SELECT r.id, 'student_id:users.stats.read.allowed'
        FROM roles r
        WHERE r.app_id = core_app_id
          AND r.name IN ('user', 'reviewer')
        ON CONFLICT (role_id, permission) DO NOTHING;
    END
$$;

COMMIT;
