BEGIN;

-- 在线状态默认可见性从 private 改为 public。
-- 只修改列默认值，不覆盖已存在用户已经保存的 presence 设置。
ALTER TABLE users
    ALTER COLUMN visibilities SET DEFAULT '{"real_name":"private","followers":"private","following":"private","presence":"public"}';

COMMIT;
