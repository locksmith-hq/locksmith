-- A found key that is the current value of a stored secret is recorded once in the audit log, when a scan first sees it
-- (locksmith-roadmap docs/design/secret-scanning.md, slice S5). `in_use` remembers that it was: it is false again once
-- that secret has another value, so putting the leaked value back is recorded too.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE scan_findings ADD COLUMN in_use boolean NOT NULL DEFAULT false;
CREATE INDEX scan_findings_in_use_idx ON scan_findings (org_id) WHERE in_use;
GRANT UPDATE (in_use) ON scan_findings TO locksmith_app;

RESET ROLE;
