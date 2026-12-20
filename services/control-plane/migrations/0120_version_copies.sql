-- Point-in-time recovery, slice P5 (roadmap docs/design/point-in-time-recovery.md, RC-4): a value copied into another
-- secret.
--
-- "Restore into a new project" makes a new project with the state of an old one at a moment: new environments and new
-- secrets, so every copied value is sealed again by the gateway, bound to the new secret (a version's ciphertext is
-- bound to its own org, secret and version). A `version_restores` row with `from_secret_id` set is such a copy: the
-- gateway opens version `from_version` of `from_secret_id` and stores it as version `to_version` of `secret_id`.
-- Left empty, the row is "Restore this version" on one secret, as before (migration 0106).
--
-- Both secrets are in the same workspace (the foreign keys name the row's own org). Only the paid build makes copies.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE version_restores
    ADD COLUMN from_secret_id uuid,
    ADD FOREIGN KEY (org_id, from_secret_id) REFERENCES secrets (org_id, id) ON DELETE CASCADE,
    DROP CONSTRAINT version_restores_check,
    -- A restore makes the secret's next version; a copy may make any version of the new secret, its first included.
    ADD CONSTRAINT version_restores_check
        CHECK (to_version > from_version OR (from_secret_id IS NOT NULL AND from_secret_id <> secret_id));

RESET ROLE;
