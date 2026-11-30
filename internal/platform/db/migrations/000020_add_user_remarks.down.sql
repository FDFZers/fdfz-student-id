BEGIN;

DROP TABLE IF EXISTS user_remarks;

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
            WHERE permission IN (
                'student_id:user.remark.read',
                'student_id:user.remark.write',
                'student_id:users.remark.read',
                'student_id:users.remark.write'
            );

            DELETE FROM permission_implies
            WHERE permission_id IN (
                SELECT id
                FROM permission_defs
                WHERE app_id = core_app_id
                  AND value IN (
                      'user.remark.read',
                      'user.remark.write',
                      'users.remark.read',
                      'users.remark.write'
                  )
            )
               OR implied_permission_id IN (
                SELECT id
                FROM permission_defs
                WHERE app_id = core_app_id
                  AND value IN (
                      'user.remark.read',
                      'user.remark.write',
                      'users.remark.read',
                      'users.remark.write'
                  )
            );

            DELETE FROM permission_defs
            WHERE app_id = core_app_id
              AND value IN (
                  'user.remark.read',
                  'user.remark.write',
                  'users.remark.read',
                  'users.remark.write'
              );
        END IF;
    END
$$;

COMMIT;
