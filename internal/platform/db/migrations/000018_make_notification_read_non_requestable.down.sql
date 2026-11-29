BEGIN;

-- 恢复为可被 OAuth 应用申请。
UPDATE permission_defs
SET requestable = true
WHERE app_id = (SELECT id FROM apps WHERE lower(namespace) = 'student_id' AND deleted_at IS NULL)
  AND value = 'notification.read';

COMMIT;
