-- OAuth sign-in to MCP servers (owner decisions 2026-12-13 and 2026-12-23): an admin connects a server once, and each
-- user signs in to it with their own accounts, several if they want. Their agents use those accounts and nobody else's.
--
-- `mcp_oauth_clients` is what Locksmith is to a server's authorization server: the endpoints the gateway discovered
-- (RFC 9728, RFC 8414) and the client it registered there (RFC 7591), a client metadata document, or one an admin
-- typed in. It is made while the first sign-in is under way, so it has no server until that server is saved; the
-- newest client of a server is the one new sign-ins use.
--
-- `mcp_server_accounts` is one account of one user at one server. Its token set is sealed by the gateway to the
-- workspace's seal key, as an integration's is (migration 0113), in `integration_credentials` with the provider
-- `mcp`. An account keeps the client it signed in with: a refresh token works only for that client.
--
-- `mcp_account_agents` holds the agents that use another account than their user's default one.
--
-- Accounts go with their user's membership, their server and their client (ON DELETE CASCADE), and take the sealed
-- token set with them (`drop_mcp_credential`). `deleted_rows` keeps the copies until the purge.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE mcp_oauth_clients (
    id                     uuid        PRIMARY KEY DEFAULT uuidv7(),
    org_id                 uuid        NOT NULL REFERENCES orgs (id),
    -- NULL until the server is saved.
    server_id              uuid,
    -- The MCP server's address the client was made for.
    url                    text        NOT NULL CHECK (url ~ '^https?://' AND length(url) <= 2048),
    issuer                 text        NOT NULL CHECK (length(issuer) BETWEEN 1 AND 2048),
    authorization_endpoint text        NOT NULL CHECK (length(authorization_endpoint) BETWEEN 1 AND 2048),
    token_endpoint         text        NOT NULL CHECK (length(token_endpoint) BETWEEN 1 AND 2048),
    client_id              text        NOT NULL CHECK (length(client_id) BETWEEN 1 AND 2048),
    -- The client's secret, sealed (`integration_credentials.id`); NULL for a public client.
    secret_credential_id   uuid        REFERENCES integration_credentials (id),
    token_auth             text        NOT NULL CHECK (token_auth IN ('none', 'basic', 'post')),
    scope                  text        CHECK (length(scope) <= 8192),
    -- RFC 8707: the server's own identifier, sent with every authorization and token request.
    resource               text        NOT NULL CHECK (length(resource) BETWEEN 1 AND 2048),
    -- The authorization server says it names itself in its answer (RFC 9207): an answer without `iss` is refused.
    iss_required           boolean     NOT NULL DEFAULT false,
    source                 text        NOT NULL CHECK (source IN ('registered', 'metadata_document', 'manual')),
    -- The redirect URI it was registered with: a gateway at another address needs another client.
    redirect_uri           text        NOT NULL CHECK (length(redirect_uri) <= 2048),
    -- When the client's secret ends, if the authorization server said so.
    expires_at             timestamptz,
    created_by             uuid,
    created_at             timestamptz NOT NULL DEFAULT now(),
    CHECK ((token_auth = 'none') = (secret_credential_id IS NULL)),
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, server_id) REFERENCES mcp_servers (org_id, id) ON DELETE CASCADE
);
CREATE INDEX mcp_oauth_clients_server_idx ON mcp_oauth_clients (org_id, server_id, created_at DESC);

CREATE TABLE mcp_server_accounts (
    id                  uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id           text        NOT NULL DEFAULT new_public_id('mca') CHECK (public_id ~ '^mca_[A-Za-z0-9]{14}$'),
    org_id              uuid        NOT NULL REFERENCES orgs (id),
    server_id           uuid        NOT NULL,
    user_id             uuid        NOT NULL,
    client_id           uuid        NOT NULL,
    -- What its user calls it ("Work"): unique among their accounts at this server.
    name                text        NOT NULL CHECK (btrim(name) <> '' AND length(name) <= 60),
    is_default          boolean     NOT NULL DEFAULT false,
    status              text        NOT NULL DEFAULT 'connected' CHECK (status IN ('connected', 'needs_sign_in')),
    credential_id       uuid        NOT NULL REFERENCES integration_credentials (id),
    -- Held by the gateway that is refreshing the access token, so one refresh token is never spent twice.
    refresh_lease_until timestamptz,
    signed_in_at        timestamptz NOT NULL DEFAULT now(),
    created_at          timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    -- An agent is given only an account of the same server.
    UNIQUE (org_id, server_id, id),
    UNIQUE (org_id, server_id, user_id, name),
    FOREIGN KEY (org_id, server_id) REFERENCES mcp_servers (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, client_id) REFERENCES mcp_oauth_clients (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, user_id) REFERENCES memberships (org_id, user_id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX mcp_server_accounts_public_id_key ON mcp_server_accounts (public_id);
CREATE UNIQUE INDEX mcp_server_accounts_one_default
    ON mcp_server_accounts (org_id, server_id, user_id) WHERE is_default;
CREATE INDEX mcp_server_accounts_client_idx ON mcp_server_accounts (org_id, client_id);
CREATE INDEX mcp_server_accounts_user_idx ON mcp_server_accounts (org_id, user_id);
CREATE INDEX mcp_server_accounts_credential_idx ON mcp_server_accounts (credential_id);
CREATE INDEX mcp_oauth_clients_credential_idx ON mcp_oauth_clients (secret_credential_id);

CREATE TABLE mcp_account_agents (
    org_id     uuid        NOT NULL REFERENCES orgs (id),
    agent_id   uuid        NOT NULL,
    server_id  uuid        NOT NULL,
    account_id uuid        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, agent_id, server_id),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, server_id, account_id) REFERENCES mcp_server_accounts (org_id, server_id, id)
        ON DELETE CASCADE
);
CREATE INDEX mcp_account_agents_account_idx ON mcp_account_agents (org_id, account_id);

ALTER TABLE mcp_oauth_clients ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_oauth_clients FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mcp_oauth_clients
    USING (org_id = current_org_id()) WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp_oauth_clients TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON mcp_oauth_clients
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

ALTER TABLE mcp_server_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_server_accounts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mcp_server_accounts
    USING (org_id = current_org_id()) WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp_server_accounts TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON mcp_server_accounts
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

ALTER TABLE mcp_account_agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_account_agents FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mcp_account_agents
    USING (org_id = current_org_id()) WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp_account_agents TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON mcp_account_agents
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

CREATE TRIGGER register_public_id AFTER INSERT ON mcp_server_accounts
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

-- A sealed token set or client secret goes with the row that named it, however that row went: disconnected, replaced
-- by a refresh, or deleted with its server or its user's membership.
CREATE FUNCTION drop_mcp_credential() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    IF TG_TABLE_NAME = 'mcp_oauth_clients' THEN
        DELETE FROM integration_credentials WHERE id = OLD.secret_credential_id;
    ELSE
        DELETE FROM integration_credentials WHERE id = OLD.credential_id;
    END IF;
    RETURN NULL;
END
$$;
CREATE TRIGGER drop_mcp_credential AFTER DELETE ON mcp_oauth_clients
    FOR EACH ROW WHEN (OLD.secret_credential_id IS NOT NULL) EXECUTE FUNCTION drop_mcp_credential();
CREATE TRIGGER drop_mcp_credential AFTER DELETE ON mcp_server_accounts
    FOR EACH ROW EXECUTE FUNCTION drop_mcp_credential();
CREATE TRIGGER drop_replaced_mcp_credential AFTER UPDATE OF credential_id ON mcp_server_accounts
    FOR EACH ROW WHEN (OLD.credential_id <> NEW.credential_id) EXECUTE FUNCTION drop_mcp_credential();

-- A sign-in to an MCP server is a flow like an integration's, with the provider `mcp`: the server's address, the
-- saved server it is for (none while one is being added), the account that signs in again or the new one's name, and
-- the client, once the gateway has one. An admin who registered Locksmith at the vendor by hand gives its client id
-- and sealed secret.
ALTER TABLE integration_oauth_flows
    ADD COLUMN mcp_url                 text CHECK (mcp_url ~ '^https?://' AND length(mcp_url) <= 2048),
    ADD COLUMN mcp_server_id           uuid,
    ADD COLUMN mcp_account_id          uuid,
    ADD COLUMN mcp_account_name        text CHECK (length(mcp_account_name) <= 60),
    ADD COLUMN mcp_oauth_client_id     uuid,
    ADD COLUMN mcp_manual_client_id    text CHECK (length(mcp_manual_client_id) BETWEEN 1 AND 2048),
    ADD COLUMN mcp_manual_credential_id uuid,
    ADD CONSTRAINT integration_oauth_flows_mcp_check CHECK ((provider = 'mcp') = (mcp_url IS NOT NULL)),
    ADD FOREIGN KEY (org_id, mcp_server_id) REFERENCES mcp_servers (org_id, id) ON DELETE CASCADE,
    ADD FOREIGN KEY (org_id, mcp_account_id) REFERENCES mcp_server_accounts (org_id, id) ON DELETE CASCADE,
    ADD FOREIGN KEY (org_id, mcp_oauth_client_id) REFERENCES mcp_oauth_clients (org_id, id)
        ON DELETE SET NULL (mcp_oauth_client_id);

CREATE INDEX integration_oauth_flows_mcp_credential_idx ON integration_oauth_flows (org_id, credential_id)
    WHERE provider = 'mcp';

-- A client secret an admin typed in becomes the sign-in's own: no connection can name it from then on.
GRANT UPDATE (provider) ON integration_credentials TO locksmith_app;

-- `oauth`: the gateway sends the account of the agent's user, so the server itself holds no credential.
ALTER TABLE mcp_servers DROP CONSTRAINT mcp_servers_auth_check;
ALTER TABLE mcp_servers ADD CONSTRAINT mcp_servers_auth_check CHECK (auth IN ('none', 'secret_header', 'oauth'));
ALTER TABLE mcp_servers ADD CONSTRAINT mcp_servers_oauth_check
    CHECK (auth <> 'oauth' OR (secret_id IS NULL AND header IS NULL AND template IS NULL AND NOT require_secret_grant));

-- A check may sign in with an account (a saved one, or the token set of a server being added).
ALTER TABLE mcp_server_checks DROP CONSTRAINT mcp_server_checks_auth_check;
ALTER TABLE mcp_server_checks ADD CONSTRAINT mcp_server_checks_auth_check
    CHECK (auth IN ('none', 'secret_header', 'oauth'));
ALTER TABLE mcp_server_checks
    ADD COLUMN oauth_credential_id uuid,
    ADD COLUMN oauth_account_id    uuid,
    ADD CONSTRAINT mcp_server_checks_oauth_check CHECK (
        (auth = 'oauth') = (oauth_credential_id IS NOT NULL)
        AND (auth <> 'oauth' OR (secret_id IS NULL AND header IS NULL AND template IS NULL)));

RESET ROLE;
