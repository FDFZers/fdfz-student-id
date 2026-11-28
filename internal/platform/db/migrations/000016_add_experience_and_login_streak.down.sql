BEGIN;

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
            DELETE FROM role_permissions
            WHERE permission = 'student_id:users.experience.amount.read';

            DELETE FROM permission_implies
            WHERE permission_id IN (
                SELECT id FROM permission_defs
                WHERE app_id = core_app_id
                  AND value IN (
                      'user.experience.amount.read',
                      'users.experience.amount.read',
                      'user.experience.log.read',
                      'users.experience.log.read'
                  )
            )
               OR implied_permission_id IN (
                SELECT id FROM permission_defs
                WHERE app_id = core_app_id
                  AND value IN (
                      'user.experience.amount.read',
                      'users.experience.amount.read',
                      'user.experience.log.read',
                      'users.experience.log.read'
                  )
            );

            DELETE FROM permission_defs
            WHERE app_id = core_app_id
              AND value IN (
                  'user.experience.amount.read',
                  'users.experience.amount.read',
                  'user.experience.log.read',
                  'users.experience.log.read'
              );
        END IF;
    END
$$;

ALTER TABLE apps
    DROP COLUMN experience_enabled;

DROP TABLE IF EXISTS user_login_streak;
DROP TABLE IF EXISTS user_experience_logs;
DROP TABLE IF EXISTS user_experience;

COMMIT;
