-- Point-in-time recovery, slice P1 (roadmap docs/design/point-in-time-recovery.md, RC-2 and RC-5): "Restore this
-- version" on one secret.
--
-- Versions are append-only and a version's ciphertext is bound to its own number, so bringing back version k of a
-- secret whose newest is N means a new version N+1 holding k's value. This API cannot open a value, so the gateway
-- does it: it opens version k, seals the value again for N+1, and seals the new data key to the environment's active
-- X-Wing key.
--
-- A row here is one such request, made by a person in the console. The gateway's call names only the row: it reads
-- the secret and the two version numbers back from this API (`GET /internal/v1/version-restores/{id}`), which serves
-- a row only while it waits for its version and for a minute at most, so a holder of the service token cannot roll
-- a secret back that nobody asked to. `stored_at` is set when the new version is stored, in the same transaction.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE version_restores (
    id             uuid        PRIMARY KEY DEFAULT uuidv7(),
    org_id         uuid        NOT NULL REFERENCES orgs (id),
    project_id     uuid        NOT NULL,
    environment_id uuid        NOT NULL,
    secret_id      uuid        NOT NULL,
    from_version   integer     NOT NULL CHECK (from_version >= 1),
    to_version     integer     NOT NULL CHECK (to_version > from_version),
    -- Null when no person asked (the dev-only service under the dev org header).
    requested_by   uuid        REFERENCES users (id),
    created_at     timestamptz NOT NULL DEFAULT now(),
    stored_at      timestamptz,
    FOREIGN KEY (org_id, project_id, environment_id)
        REFERENCES environments (org_id, project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, secret_id) REFERENCES secrets (org_id, id) ON DELETE CASCADE
);
CREATE INDEX version_restores_secret_idx ON version_restores (org_id, secret_id, created_at);

ALTER TABLE version_restores ENABLE ROW LEVEL SECURITY;
ALTER TABLE version_restores FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON version_restores
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());

CREATE TRIGGER keep_deleted_row BEFORE DELETE ON version_restores
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

GRANT SELECT, INSERT ON version_restores TO locksmith_app;
GRANT UPDATE (stored_at) ON version_restores TO locksmith_app;

RESET ROLE;
