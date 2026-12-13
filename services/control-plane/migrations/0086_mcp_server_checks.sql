-- Connect means verified (owner decision CV-1, roadmap verified-connections-and-mcp-directory.md, slice CV3): an MCP
-- server is saved only after the gateway reached it, signed in and listed its tools.
--
-- `mcp_server_checks` holds the server an owner or admin is connecting, for the minute the check takes. The API
-- writes the row, then asks the gateway to run check `id` (`POST /internal/v1/mcp-checks/{id}/run`); the gateway
-- reads the row back (`GET /internal/v1/mcp-checks/{id}`), so a caller holding the gateway's token cannot point a
-- secret at an address of its choosing. A row older than a minute is never served. Rows stay as the record of what
-- was tried; nothing reads them after the minute.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE mcp_server_checks (
    id             uuid        PRIMARY KEY DEFAULT uuidv7(),
    org_id         uuid        NOT NULL REFERENCES orgs (id),
    url            text        NOT NULL CHECK (url ~ '^https?://' AND length(url) <= 2048),
    auth           text        NOT NULL CHECK (auth IN ('none', 'secret_header')),
    secret_id      uuid,
    secret_version integer     CHECK (secret_version >= 1),
    header         text        CHECK (header ~ '^[A-Za-z0-9-]{1,64}$'),
    template       text        CHECK (length(template) <= 512),
    -- What the gateway answered: `ok`, or its fixed reason (`upstream_error`, `upstream_unreachable`...).
    outcome        text        CHECK (outcome ~ '^[a-z_]{1,40}$'),
    created_by     uuid,
    created_at     timestamptz NOT NULL DEFAULT now(),
    CHECK (auth <> 'none' OR (secret_id IS NULL AND header IS NULL AND template IS NULL)),
    -- `secret_id` goes null if the secret is deleted later; the check had one when it ran.
    CHECK (auth <> 'secret_header' OR (header IS NOT NULL AND template IS NOT NULL AND secret_version IS NOT NULL)),
    FOREIGN KEY (org_id, secret_id) REFERENCES secrets (org_id, id) ON DELETE SET NULL (secret_id)
);
CREATE INDEX mcp_server_checks_org_idx ON mcp_server_checks (org_id, created_at DESC);

ALTER TABLE mcp_server_checks ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_server_checks FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mcp_server_checks
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp_server_checks TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON mcp_server_checks
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
