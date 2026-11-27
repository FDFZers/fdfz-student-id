BEGIN;

-- 删除用户名功能引入的权限与授权残留。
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
            WHERE role_id IN (SELECT id FROM roles WHERE app_id = core_app_id)
              AND permission IN (
                  'student_id:user.username.read.history',
                  'student_id:users.username.read.history',
                  'student_id:users.profile.update.username'
              );

            DELETE FROM user_permission_grants
            WHERE permission IN (
                'student_id:user.username.read.history',
                'student_id:users.username.read.history',
                'student_id:users.profile.update.username'
            );

            -- OAuth 授权与应用申请中只存权限串，删除定义前先剔除。
            UPDATE oauth_authorizations
            SET permissions = COALESCE(
                (
                    SELECT array_agg(p)
                    FROM unnest(permissions) AS t(p)
                    WHERE p NOT IN (
                        'student_id:user.username.read.history',
                        'student_id:users.username.read.history',
                        'student_id:users.profile.update.username'
                    )
                ),
                '{}'
            )
            WHERE EXISTS (
                SELECT 1
                FROM unnest(permissions) AS t(p)
                WHERE p IN (
                    'student_id:user.username.read.history',
                    'student_id:users.username.read.history',
                    'student_id:users.profile.update.username'
                )
            );

            UPDATE apps
            SET requested_perms = COALESCE(
                (
                    SELECT array_agg(p)
                    FROM unnest(requested_perms) AS t(p)
                    WHERE p NOT IN (
                        'student_id:user.username.read.history',
                        'student_id:users.username.read.history',
                        'student_id:users.profile.update.username'
                    )
                ),
                '{}'
            )
            WHERE EXISTS (
                SELECT 1
                FROM unnest(requested_perms) AS t(p)
                WHERE p IN (
                    'student_id:user.username.read.history',
                    'student_id:users.username.read.history',
                    'student_id:users.profile.update.username'
                )
            );

            -- 恢复基础资料权限描述
            UPDATE permission_defs
            SET description = '修改个人基础资料'
            WHERE app_id = core_app_id
              AND value = 'user.profile.update.basic';

            UPDATE permission_defs
            SET description = '修改他人基础资料'
            WHERE app_id = core_app_id
              AND value = 'users.profile.update.basic';

            -- permission_implies 通过外键级联删除
            DELETE FROM permission_defs
            WHERE app_id = core_app_id
              AND value IN (
                  'user.username.read.history',
                  'users.username.read.history',
                  'users.profile.update.username'
              );
        END IF;
    END
$$;

DROP TABLE IF EXISTS user_username_changes;

COMMIT;
