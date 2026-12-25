-- Which stored secret a key found in a repository is (locksmith-roadmap docs/design/secret-scanning.md, slice S3).
--
-- The gateway makes a mark of a value: an HMAC under a key that comes from the private half of the workspace's seal
-- key, which only the gateway's KMS credential unwraps. Equal marks are equal values, and a copy of this database can
-- test no guess against them. `key_id` names the seal key: marks of two keys say nothing about each other.
--
-- * `secret_marks`: one per stored version. `mark` is null for a value that is not compared (it is short), so that it
--   is not asked about again. `retry_at` is set when the version could not be opened: it is asked about then.
-- * `scan_findings.mark`: of the key that was found. Null when the job sent none.
-- * `scan_settings.match_secrets`: whether jobs may send what they found, sealed to the workspace's key.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE scan_settings ADD COLUMN match_secrets boolean NOT NULL DEFAULT true;
ALTER TABLE scan_findings ADD COLUMN mark bytea CHECK (length(mark) = 32);
ALTER TABLE scan_findings ADD COLUMN mark_key_id uuid;
ALTER TABLE scan_findings ADD CHECK ((mark IS NULL) = (mark_key_id IS NULL));

CREATE TABLE secret_marks (
    org_id     uuid        NOT NULL REFERENCES orgs (id),
    secret_id  uuid        NOT NULL,
    version    integer     NOT NULL,
    key_id     uuid        NOT NULL,
    mark       bytea       CHECK (length(mark) = 32),
    retry_at   timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, secret_id, version),
    FOREIGN KEY (org_id, secret_id, version) REFERENCES secret_versions (org_id, secret_id, version) ON DELETE CASCADE,
    CHECK (mark IS NULL OR retry_at IS NULL)
);
CREATE INDEX secret_marks_mark_idx ON secret_marks (org_id, mark) WHERE mark IS NOT NULL;

ALTER TABLE secret_marks ENABLE ROW LEVEL SECURITY;
ALTER TABLE secret_marks FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON secret_marks
    USING (org_id = current_org_id()) WITH CHECK (org_id = current_org_id());

GRANT SELECT, INSERT ON secret_marks TO locksmith_app;
GRANT UPDATE (key_id, mark, retry_at, created_at) ON secret_marks TO locksmith_app;
GRANT UPDATE (match_secrets) ON scan_settings TO locksmith_app;
GRANT UPDATE (mark, mark_key_id) ON scan_findings TO locksmith_app;

-- Nothing is deleted for real (0028).
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON secret_marks
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

RESET ROLE;
