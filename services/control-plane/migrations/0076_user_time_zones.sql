-- Each person's time zone, so emails can show times the way the console does.
--
-- The console reads the browser's IANA zone (`Asia/Jerusalem`) and saves it on the person's own row through
-- `PATCH /v1/me` when it differs. Email delivery reads it to write the time in that zone; a person with none
-- (they have not opened the console since) gets GMT, as before. The API checks the name against the zones this
-- build knows; the column only keeps the shape sane.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE users ADD COLUMN time_zone text CHECK (
    time_zone IS NULL
    OR (char_length(time_zone) BETWEEN 1 AND 64 AND time_zone ~ '^[A-Za-z0-9_+/-]+$')
);

-- Writes still follow `tenant_isolation`: a user updates only their own row, signed in as it.
GRANT UPDATE (time_zone) ON users TO locksmith_app;

RESET ROLE;
