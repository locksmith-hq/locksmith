-- Authorized hub connections (change m2-hub-authorize): what a person lets an app do on the hub MCP.
--
-- An app (Claude Code, an IDE, any MCP client) signs in to the hub `/mcp` through Locksmith's own OAuth server
-- (`/v1/oauth`). On the Authorize page the person picks the projects and environments it may work in and a level
-- for each area of tools (`ls_mcp_server::access`); this is a connection. The hub lists and runs a tool only when
-- the connection's level for the tool's area allows it, in the places the connection covers, and never more than
-- the person's own role allows at that moment.
--
-- * `hub_connections.levels`: `{"<area>": "<level>"}`; an area left out is `none`.
-- * `hub_connections.expires_at`: 60 days after the person last authorized it (set by Locksmith, not chosen).
-- * `hub_connection_places`: the environments it may work in, one row each. A project with no row is not covered.
--   Projects are never covered by default: a new one is added by authorizing again or by changing the connection.
-- * `hub_connection_codes`: OAuth authorization codes (SHA-256 only), good once for 60 seconds.
-- * `hub_connection_tokens`: access tokens (one hour) and refresh tokens (until the connection ends), SHA-256 only.
--
-- No table holds a code, a token or a secret value.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE hub_connections (
    id            uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id     text        NOT NULL DEFAULT new_public_id('hcn') CHECK (public_id ~ '^hcn_[A-Za-z0-9]{14}$'),
    org_id        uuid        NOT NULL REFERENCES orgs (id),
    user_id       uuid        NOT NULL REFERENCES users (id),
    client_id     text        NOT NULL CHECK (btrim(client_id) <> '' AND length(client_id) <= 4096),
    -- As the app registered itself (informational, never a key).
    client_name   text        NOT NULL DEFAULT '' CHECK (length(client_name) <= 200),
    levels        jsonb       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(levels) = 'object'),
    created_at    timestamptz NOT NULL DEFAULT now(),
    authorized_at timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    last_used_at  timestamptz,
    -- NULL: active. Set once (the person or an admin removed it) and never cleared.
    revoked_at    timestamptz,
    UNIQUE (org_id, id)
);

CREATE INDEX hub_connections_user ON hub_connections (org_id, user_id);
CREATE UNIQUE INDEX hub_connections_public_id_key ON hub_connections (public_id);

CREATE TABLE hub_connection_places (
    org_id         uuid NOT NULL,
    connection_id  uuid NOT NULL,
    project_id     uuid NOT NULL,
    environment_id uuid NOT NULL,
    PRIMARY KEY (org_id, connection_id, environment_id),
    FOREIGN KEY (org_id, connection_id) REFERENCES hub_connections (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, project_id, environment_id)
        REFERENCES environments (org_id, project_id, id) ON DELETE CASCADE
);

CREATE TABLE hub_connection_codes (
    id             uuid        PRIMARY KEY DEFAULT uuidv7(),
    org_id         uuid        NOT NULL,
    connection_id  uuid        NOT NULL,
    code_hash      text        NOT NULL CHECK (code_hash ~ '^[0-9a-f]{64}$'),
    client_id      text        NOT NULL CHECK (length(client_id) <= 4096),
    redirect_uri   text        NOT NULL CHECK (length(redirect_uri) <= 2048),
    code_challenge text        NOT NULL CHECK (code_challenge ~ '^[A-Za-z0-9_-]{43}$'),
    expires_at     timestamptz NOT NULL,
    used_at        timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, code_hash),
    FOREIGN KEY (org_id, connection_id) REFERENCES hub_connections (org_id, id) ON DELETE CASCADE
);

CREATE TABLE hub_connection_tokens (
    id            uuid        PRIMARY KEY DEFAULT uuidv7(),
    org_id        uuid        NOT NULL,
    connection_id uuid        NOT NULL,
    kind          text        NOT NULL CHECK (kind IN ('access', 'refresh')),
    token_hash    text        NOT NULL CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    expires_at    timestamptz NOT NULL,
    revoked_at    timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, token_hash),
    FOREIGN KEY (org_id, connection_id) REFERENCES hub_connections (org_id, id) ON DELETE CASCADE
);

-- Nothing is deleted for real (0028): a removed place or an ended connection is kept until the purge.
ALTER TABLE hub_connections ENABLE ROW LEVEL SECURITY;
ALTER TABLE hub_connections FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON hub_connections
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON hub_connections TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON hub_connections
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER register_public_id AFTER INSERT ON hub_connections
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

ALTER TABLE hub_connection_places ENABLE ROW LEVEL SECURITY;
ALTER TABLE hub_connection_places FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON hub_connection_places
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON hub_connection_places TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON hub_connection_places
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

ALTER TABLE hub_connection_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE hub_connection_codes FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON hub_connection_codes
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON hub_connection_codes TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON hub_connection_codes
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

ALTER TABLE hub_connection_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE hub_connection_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON hub_connection_tokens
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON hub_connection_tokens TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON hub_connection_tokens
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

RESET ROLE;
