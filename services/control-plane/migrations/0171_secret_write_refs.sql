-- A client's own name for one write of a secret's value (roadmap docs/design/terraform-provider.md).
--
-- A client that may stop after a write was saved but before it heard so (Terraform, a script) names the write, for
-- example `2026-12`. The same name again for the same secret answers what the first one became and saves nothing, so an
-- old value never comes back over a newer one. It is not secret and says nothing of what was written.
--
-- Adding a column stops reads of the table until the migration commits, and the gateway reads `secret_versions` to serve
-- secrets. So this one scans nothing (`NOT VALID` still checks every new row), and 0172 does the slow part.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE secret_versions ADD COLUMN client_ref text;
ALTER TABLE secret_versions ADD CONSTRAINT secret_versions_client_ref_check
    CHECK (client_ref ~ '^[A-Za-z0-9._:-]{1,64}$') NOT VALID;

-- Kept after the change is decided, so the client can ask what became of it.
ALTER TABLE secret_changes ADD COLUMN client_ref text;
ALTER TABLE secret_changes ADD CONSTRAINT secret_changes_client_ref_check
    CHECK (client_ref ~ '^[A-Za-z0-9._:-]{1,64}$') NOT VALID;

RESET ROLE;
