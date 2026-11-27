BEGIN;

-- =============================================
-- 应用统计数据写入授权
--   oauth_authorizations.allow_stats：授权时用户是否允许该应用更新自己的统计数据。
-- 既有授权默认 FALSE，需要用户重新授权并勾选后才允许写入。
-- =============================================
ALTER TABLE oauth_authorizations
    ADD COLUMN allow_stats BOOLEAN NOT NULL DEFAULT FALSE;

COMMIT;
