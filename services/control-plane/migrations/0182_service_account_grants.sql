-- What a service account may read (locksmith-roadmap docs/design/ci-and-terminal-secrets.md, "Service accounts").
--
-- A row gives the values of one secret, or of every secret of one environment, later ones included. A restricted secret
-- (PK-3) comes with the environment only when `includes_restricted` says so; a row that names it is enough by itself.
-- Every row ends, at most 6 months after it was given: giving it again renews it. Agents have a table of their own
-- (`agent_grants`), and nothing that serves agents reads this one.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE service_account_grants (
    id                  uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id           text        NOT NULL DEFAULT new_public_id('sag') CHECK (public_id ~ '^sag_[A-Za-z0-9]{14}$'),
    org_id              uuid        NOT NULL REFERENCES orgs (id),
    service_account_id  uuid        NOT NULL,
    project_id          uuid        NOT NULL,
    environment_id      uuid        NOT NULL,
    secret_id           uuid,
    includes_restricted boolean     NOT NULL DEFAULT false,
    created_by          uuid        REFERENCES users (id),
    created_at          timestamptz NOT NULL DEFAULT now(),
    expires_at          timestamptz NOT NULL,
    UNIQUE (org_id, id),
    CONSTRAINT service_account_grants_target_key
        UNIQUE NULLS NOT DISTINCT (org_id, service_account_id, environment_id, secret_id),
    CHECK (secret_id IS NULL OR NOT includes_restricted),
    FOREIGN KEY (org_id, service_account_id) REFERENCES service_accounts (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, project_id, environment_id)
        REFERENCES environments (org_id, project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, secret_id) REFERENCES secrets (org_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX service_account_grants_public_id_key ON service_account_grants (public_id);
-- For the cascades.
CREATE INDEX service_account_grants_environment ON service_account_grants (org_id, project_id, environment_id);
CREATE INDEX service_account_grants_secret ON service_account_grants (org_id, secret_id) WHERE secret_id IS NOT NULL;

ALTER TABLE service_account_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE service_account_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON service_account_grants
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());

GRANT SELECT, INSERT, DELETE ON service_account_grants TO locksmith_app;
GRANT UPDATE (includes_restricted, created_by, created_at, expires_at) ON service_account_grants TO locksmith_app;

CREATE TRIGGER register_public_id AFTER INSERT ON service_account_grants
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

-- Nothing is deleted for real (0028).
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON service_account_grants
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

RESET ROLE;
