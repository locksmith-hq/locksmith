-- Agent sign-in from an MCP client through the console (change c1-connect-agent): OAuth 2.1 authorization
-- codes for the gateway's `/mcp`.
--
-- A person approves a client (Claude Code, the Claude app, any MCP client) on the console's Connect page;
-- the API makes an agent for it and one code here. The client exchanges the code, with its PKCE verifier,
-- at `POST /v1/oauth/token` for a 15-minute agent token and a refresh token (the agent's enrollment secret,
-- replaced at that moment). A code is good once, for 60 seconds.
--
-- * `code_hash`: SHA-256 of the code (hex). The code itself is never stored.
-- * `client_id`: the registered client (RFC 7591), which carries its redirect URIs and name; `redirect_uri`
--   is the one this request named and must come back unchanged at the exchange.
-- * `code_challenge`: the S256 PKCE challenge.
-- * `used_at`: set by the one exchange that wins; a code is never deleted on use.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE agent_oauth_codes (
    id             uuid        PRIMARY KEY DEFAULT uuidv7(),
    org_id         uuid        NOT NULL REFERENCES orgs (id),
    agent_id       uuid        NOT NULL,
    code_hash      text        NOT NULL CHECK (code_hash ~ '^[0-9a-f]{64}$'),
    client_id      text        NOT NULL CHECK (length(client_id) <= 4096),
    redirect_uri   text        NOT NULL CHECK (length(redirect_uri) <= 2048),
    code_challenge text        NOT NULL CHECK (code_challenge ~ '^[A-Za-z0-9_-]{43}$'),
    created_by     uuid,
    expires_at     timestamptz NOT NULL,
    used_at        timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, code_hash),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id) ON DELETE CASCADE
);

ALTER TABLE agent_oauth_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_oauth_codes FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON agent_oauth_codes
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());

GRANT SELECT, INSERT, UPDATE, DELETE ON agent_oauth_codes TO locksmith_app;

-- Nothing is deleted for real (0028): a code that goes with its agent is kept until the purge.
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON agent_oauth_codes
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

RESET ROLE;
