BEGIN;

ALTER TABLE users
    ALTER COLUMN visibilities SET DEFAULT '{"real_name":"private","followers":"private","following":"private","presence":"private"}';

COMMIT;
