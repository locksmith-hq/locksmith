-- KMS defaults for the workspace (owner request 2026-12-20): what a new key and a deletion start with when the
-- request leaves them out. Owners and admins change them on the KMS Settings page; each key keeps its own afterwards.
--
-- * `kms_rotation_days` 1 to 3650: a new key rotates every this many days. NULL: new keys rotate by hand only.
--   90 by default, what the console's new-key dialog already picked.
-- * `kms_deletion_days` 7 to 30: how long a scheduled deletion waits. 30 by default, as before.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE orgs
    ADD COLUMN kms_rotation_days integer DEFAULT 90
        CHECK (kms_rotation_days IS NULL OR kms_rotation_days BETWEEN 1 AND 3650),
    ADD COLUMN kms_deletion_days integer NOT NULL DEFAULT 30
        CHECK (kms_deletion_days BETWEEN 7 AND 30);

RESET ROLE;
