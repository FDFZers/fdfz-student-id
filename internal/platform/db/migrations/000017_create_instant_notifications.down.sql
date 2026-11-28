BEGIN;

UPDATE permission_defs
SET description = '查看个人站内通知'
WHERE app_id = (SELECT id FROM apps WHERE lower(namespace) = 'student_id' AND deleted_at IS NULL)
  AND value = 'notification.read';

DROP TABLE IF EXISTS instant_notifications;

COMMIT;
