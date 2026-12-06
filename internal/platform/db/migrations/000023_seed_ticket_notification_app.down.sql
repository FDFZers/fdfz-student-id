BEGIN;

DELETE FROM apps a
WHERE lower(a.namespace) = 'ffhub_ticket'
  AND a.deleted_at IS NULL
  AND NOT EXISTS (
      SELECT 1
      FROM notifications n
      WHERE n.app_id = a.id
  );

COMMIT;
