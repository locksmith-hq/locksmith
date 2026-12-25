-- A client's own name for one write of a secret's value (roadmap docs/design/terraform-provider.md).
--
-- A client that may stop after a write was saved but before it heard so (Terraform, a script) names the write, for
-- example `2026-12`. The same name again for the same secret answers what the first one became and saves nothing, so an
-- old value never comes back over a newer one. It is not secret and says nothing of what was written.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE secret_versions ADD COLUMN client_ref text CHECK (client_ref ~ '^[A-Za-z0-9._:-]{1,64}$');
CREATE UNIQUE INDEX secret_versions_client_ref_key ON secret_versions (org_id, secret_id, client_ref)
    WHERE client_ref IS NOT NULL;

-- Kept after the change is decided, so the client can ask what became of it.
ALTER TABLE secret_changes ADD COLUMN client_ref text CHECK (client_ref ~ '^[A-Za-z0-9._:-]{1,64}$');
CREATE INDEX secret_changes_client_ref_idx ON secret_changes (org_id, secret_id, client_ref, id DESC)
    WHERE client_ref IS NOT NULL;

RESET ROLE;
