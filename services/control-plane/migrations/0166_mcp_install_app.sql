-- Locksmith's own app at a vendor whose MCP server registers no client (GitHub) is a client too (owner decision
-- 2026-12-24): `install_app`. Its secret is the gateway's setting, the same for every workspace, so no workspace keeps
-- a copy: the client signs in with a secret and names no credential.
--
-- `install_url` is where a user chooses what such an app may reach (a GitHub App's repositories).
SET LOCAL ROLE locksmith_owner;

ALTER TABLE mcp_oauth_clients DROP CONSTRAINT mcp_oauth_clients_source_check;
ALTER TABLE mcp_oauth_clients ADD CONSTRAINT mcp_oauth_clients_source_check
    CHECK (source IN ('registered', 'metadata_document', 'manual', 'install_app'));
ALTER TABLE mcp_oauth_clients DROP CONSTRAINT mcp_oauth_clients_check;
ALTER TABLE mcp_oauth_clients ADD CONSTRAINT mcp_oauth_clients_secret_check CHECK (
    CASE WHEN source = 'install_app' THEN token_auth <> 'none' AND secret_credential_id IS NULL
         ELSE (token_auth = 'none') = (secret_credential_id IS NULL) END);

ALTER TABLE mcp_oauth_clients ADD COLUMN install_url text
    CHECK (install_url IS NULL OR (source = 'install_app' AND install_url ~ '^https://' AND length(install_url) <= 2048));

RESET ROLE;
