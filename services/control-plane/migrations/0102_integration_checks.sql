-- Connect means verified (owner decision CV-1, roadmap verified-connections-and-mcp-directory.md, slice CV1; plan
-- easier-integrations.md, slice S1): a connection to another system is saved only after the gateway signed in to it.
--
-- `integration_checks` holds the connection a project's manager is saving, for the minute the check takes. The API
-- writes the row, then asks the gateway to run check `id` (`POST /internal/v1/integration-checks/{id}/run`); the
-- gateway reads the row back (`GET /internal/v1/integration-checks/{id}`), so a caller holding the gateway's token
-- cannot point a project's secret at a system of its choosing. A row is served once (`served_at`), and never when it
-- is older than a minute or has an outcome. Rows stay as the record of what was tried. Sign-in fields name the project's secrets by id (as
-- `integration_connections.credentials` does), never a value.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE integration_checks (
    id              uuid        PRIMARY KEY DEFAULT uuidv7(),
    org_id          uuid        NOT NULL REFERENCES orgs (id),
    project_id      uuid        NOT NULL,
    -- Set when the check is for a change to a saved connection.
    connection_id   uuid,
    provider        text        NOT NULL CHECK (provider ~ '^[a-z0-9-]{1,64}$'),
    auth_method     text        NOT NULL CHECK (auth_method ~ '^[a-z0-9-]{1,64}$'),
    config          jsonb       NOT NULL DEFAULT '{}',
    credentials     jsonb       NOT NULL DEFAULT '{}',
    -- Where a check that needs a target looks (a repository, a workspace): a sync's scope fields.
    scope           jsonb       NOT NULL DEFAULT '{}',
    target_by_admin boolean     NOT NULL DEFAULT false,
    -- What the gateway answered: `ok`, or its fixed reason (`auth`, `not_found`, `egress_denied`...).
    outcome         text        CHECK (outcome ~ '^[a-z_]{1,40}$'),
    -- When the gateway read the row: it is served once.
    served_at       timestamptz,
    created_by      uuid,
    created_at      timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id) ON DELETE CASCADE
);
CREATE INDEX integration_checks_org_idx ON integration_checks (org_id, created_at DESC);

ALTER TABLE integration_checks ENABLE ROW LEVEL SECURITY;
ALTER TABLE integration_checks FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON integration_checks
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON integration_checks TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON integration_checks
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

-- When the gateway last signed in with the connection's current settings. Connections saved before checks existed
-- have none.
ALTER TABLE integration_connections ADD COLUMN checked_at timestamptz;
