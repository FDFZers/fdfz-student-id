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
            WHERE permission = 'student_id:users.experience.write';

            DELETE FROM permission_implies
            WHERE permission_id IN (
                SELECT id
                FROM permission_defs
                WHERE app_id = core_app_id
                  AND value = 'users.experience.write'
            )
               OR implied_permission_id IN (
                SELECT id
                FROM permission_defs
                WHERE app_id = core_app_id
                  AND value = 'users.experience.write'
            );

            DELETE FROM permission_defs
            WHERE app_id = core_app_id
              AND value = 'users.experience.write';
        END IF;
    END
$$;

DROP INDEX IF EXISTS idx_user_experience_logs_operator;

ALTER TABLE user_experience_logs
    DROP COLUMN operator_user_id;

COMMIT;
