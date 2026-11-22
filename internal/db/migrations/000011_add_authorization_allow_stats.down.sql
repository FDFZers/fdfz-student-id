BEGIN;

ALTER TABLE oauth_authorizations
    DROP COLUMN allow_stats;

COMMIT;
