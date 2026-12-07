BEGIN;

UPDATE roles
SET is_public = false
WHERE app_id = (SELECT id FROM apps WHERE lower(namespace) = 'student_id' AND deleted_at IS NULL)
  AND name IN ('teacher', 'student', 'user', 'admin');

COMMIT;
