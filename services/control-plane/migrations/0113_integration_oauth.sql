-- Sign in to another system with OAuth instead of pasting a token (plan easier-integrations.md, slice S3; roadmap
-- verified-connections-and-mcp-directory.md section 3, the outbound OAuth broker).
--
-- A person who manages a project starts a sign-in (`integration_oauth_flows`). The console opens the gateway's
-- `/oauth/start` in a popup with the flow's `state`; the gateway sends the browser to the provider with a PKCE
-- challenge, and the provider sends it back to the gateway's `/oauth/callback`. The gateway exchanges the code with
-- the install's OAuth app, seals the token set to the seal key of an environment of the project, as a typed-in token
-- is sealed in the browser (migration 0107), and the API keeps the sealed token set in `integration_credentials` with
-- its `provider`. The console then saves the connection, naming it, through the usual check before save. No token ever
-- reaches the browser or this API in the clear.
--
-- A flow row holds the PKCE verifier for the ten minutes a sign-in may take (cleared when it ends) and the hash of its
-- state, never the state itself. A row is changed only by its own sign-in, and deleted with its project or
-- environment (`deleted_rows` keeps the copy).
SET LOCAL ROLE locksmith_owner;

CREATE TABLE integration_oauth_flows (
    id             uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id      text        NOT NULL DEFAULT new_public_id('oaf') CHECK (public_id ~ '^oaf_[A-Za-z0-9]{14}$'),
    org_id         uuid        NOT NULL REFERENCES orgs (id),
    project_id     uuid        NOT NULL,
    -- The environment whose seal key the token set is sealed to.
    environment_id uuid        NOT NULL,
    provider       text        NOT NULL CHECK (provider ~ '^[a-z0-9-]{1,64}$'),
    -- SHA-256 of the state the popup carries: the state itself is never stored.
    state_hash     bytea       NOT NULL UNIQUE CHECK (length(state_hash) = 32),
    -- SHA-256 of the binding the console hands the popup by `postMessage` from its own origin, so only the browser
    -- that started the sign-in can send it to the provider (a forwarded start link goes nowhere).
    binding_hash   bytea       NOT NULL CHECK (length(binding_hash) = 32),
    -- PKCE (RFC 7636): sent to the provider only with the code, by the gateway. Emptied when the flow ends.
    code_verifier  text        NOT NULL,
    -- `created`: waiting for the popup; `started`: at the provider; `exchanging`: the gateway is turning the code
    -- into tokens; `done` or `failed`.
    status         text        NOT NULL DEFAULT 'created'
                               CHECK (status IN ('created', 'started', 'exchanging', 'done', 'failed')),
    -- The gateway's fixed reason when it failed (`denied`, `exchange`...); never the provider's own text.
    reason         text        CHECK (reason ~ '^[a-z_]{1,40}$'),
    -- The token set it stored (`integration_credentials.id`), once done.
    credential_id  uuid,
    -- Who started it: only they read how it went. `NULL` with the dev header.
    created_by     uuid,
    created_at     timestamptz NOT NULL DEFAULT now(),
    finished_at    timestamptz,
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, project_id, environment_id) REFERENCES environments (org_id, project_id, id)
        ON DELETE CASCADE
);
CREATE INDEX integration_oauth_flows_project_idx ON integration_oauth_flows (org_id, project_id);
CREATE UNIQUE INDEX integration_oauth_flows_public_id_key ON integration_oauth_flows (public_id);

ALTER TABLE integration_oauth_flows ENABLE ROW LEVEL SECURITY;
ALTER TABLE integration_oauth_flows FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON integration_oauth_flows
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON integration_oauth_flows TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON integration_oauth_flows
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER register_public_id AFTER INSERT ON integration_oauth_flows
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

-- A token set an OAuth sign-in made names its provider; a typed-in token has none. A connection signs in with OAuth
-- only through a token set of its own provider, and never sends one as a plain token.
ALTER TABLE integration_credentials
    ADD COLUMN provider text CHECK (provider ~ '^[a-z0-9-]{1,64}$');

-- Refresh on use: the gateway that finds a connection's access token expired takes this lease before it spends the
-- refresh token, so two runs never refresh at once (a provider that rotates refresh tokens would refuse the second).
-- Bookkeeping, not a setting: the change trigger (migration 0105) leaves it out.
ALTER TABLE integration_connections ADD COLUMN refresh_lease_until timestamptz;
DROP TRIGGER keep_changed_row ON integration_connections;
CREATE TRIGGER keep_changed_row AFTER UPDATE ON integration_connections FOR EACH ROW
    WHEN (OLD.* IS DISTINCT FROM NEW.*)
    EXECUTE FUNCTION keep_changed_row('checked_at', 'status', 'status_reason', 'status_at', 'refresh_lease_until');
