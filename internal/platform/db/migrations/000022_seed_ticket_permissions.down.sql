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

        IF core_app_id IS NULL THEN
            RETURN;
        END IF;

        DELETE FROM role_permissions
        WHERE permission LIKE 'student_id:ticket.%'
           OR permission LIKE 'student_id:tickets.%';

        DELETE FROM user_permission_grants
        WHERE permission LIKE 'student_id:ticket.%'
           OR permission LIKE 'student_id:tickets.%';

        UPDATE oauth_authorizations
        SET permissions = ARRAY(
            SELECT permission
            FROM unnest(permissions) AS permission
            WHERE permission NOT LIKE 'student_id:ticket.%'
              AND permission NOT LIKE 'student_id:tickets.%'
        )
        WHERE EXISTS (
            SELECT 1
            FROM unnest(permissions) AS permission
            WHERE permission LIKE 'student_id:ticket.%'
               OR permission LIKE 'student_id:tickets.%'
        );

        DELETE FROM permission_defs
        WHERE app_id = core_app_id
          AND (value LIKE 'ticket.%' OR value LIKE 'tickets.%');
    END
$$;

COMMIT;
