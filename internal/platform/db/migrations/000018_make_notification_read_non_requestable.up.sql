BEGIN;

-- =============================================
-- 个人站内通知读取不再对 OAuth 应用开放申请：
-- notification.read 的 requestable 由 true 改为 false。
-- 普通用户仍通过 user 用户组的 student_id:notification.* 持有该权限，
-- 读取个人通知仅由第一方前端使用。
-- =============================================
UPDATE permission_defs
SET requestable = false
WHERE app_id = (SELECT id FROM apps WHERE lower(namespace) = 'student_id' AND deleted_at IS NULL)
  AND value = 'notification.read';

COMMIT;
