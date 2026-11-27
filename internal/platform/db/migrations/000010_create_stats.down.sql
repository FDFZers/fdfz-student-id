BEGIN;

DELETE FROM role_permissions
WHERE permission = 'student_id:users.stats.read.allowed';

DELETE FROM permission_defs
WHERE value IN (
    'user.stats.read',
    'user.stats.write',
    'users.stats.read.allowed',
    'users.stats.read'
)
  AND app_id IN (
    SELECT id
    FROM apps
    WHERE lower(namespace) = 'student_id'
);

DROP TABLE IF EXISTS user_stat_settings;
DROP TABLE IF EXISTS stat_values;
DROP TABLE IF EXISTS stat_definitions;

DROP TYPE IF EXISTS stat_visibility;
DROP TYPE IF EXISTS stat_status;
DROP TYPE IF EXISTS stat_value_type;

COMMIT;
