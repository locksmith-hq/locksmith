-- Emails before an API key ends (locksmith-roadmap docs/design/api-keys.md): 30, 7 and 1 days before.
--
-- `api_keys.reminded_days` is the last of these already sent, so each is sent once. A key that lasts no longer than a
-- reminder's days never gets that one.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE api_keys ADD COLUMN reminded_days smallint CHECK (reminded_days IN (30, 7, 1));
GRANT UPDATE (reminded_days) ON api_keys TO locksmith_app;

RESET ROLE;
