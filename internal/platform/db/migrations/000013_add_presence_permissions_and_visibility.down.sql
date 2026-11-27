BEGIN;

UPDATE users
SET visibilities = visibilities - 'presence';

ALTER TABLE users
    ALTER COLUMN visibilities SET DEFAULT '{"real_name":"private","followers":"private","following":"private"}';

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

        IF core_app_id IS NOT NULL THEN
            DELETE FROM permission_implies
            WHERE permission_id IN (
                SELECT id FROM permission_defs
                WHERE app_id = core_app_id
                  AND value IN ('users.presence.read', 'users.presence.read.allowed')
            )
              AND implied_permission_id IN (
                SELECT id FROM permission_defs
                WHERE app_id = core_app_id
                  AND value IN ('users.presence.read.allowed', 'user.presence.read')
            );

            DELETE FROM role_permissions
            WHERE permission = 'student_id:users.presence.read.allowed';

            DELETE FROM permission_defs
            WHERE app_id = core_app_id
              AND value IN (
                  'user.presence.read',
                  'users.presence.read.allowed',
                  'users.presence.read'
              );
        END IF;
    END
$$;

COMMIT;
