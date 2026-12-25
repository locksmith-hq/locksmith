-- The part of 0171 that reads the tables: secrets can be read while it runs, and a save of one waits for it.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE secret_versions VALIDATE CONSTRAINT secret_versions_client_ref_check;
ALTER TABLE secret_changes VALIDATE CONSTRAINT secret_changes_client_ref_check;

CREATE UNIQUE INDEX secret_versions_client_ref_key ON secret_versions (org_id, secret_id, client_ref)
    WHERE client_ref IS NOT NULL;
CREATE INDEX secret_changes_client_ref_idx ON secret_changes (org_id, secret_id, client_ref, id DESC)
    WHERE client_ref IS NOT NULL;

RESET ROLE;
