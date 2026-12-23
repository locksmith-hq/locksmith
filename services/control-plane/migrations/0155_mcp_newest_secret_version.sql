-- An MCP server uses its secret's newest version, as the relay does. Until now the server kept the number that was the
-- newest when it was connected, so saving a new value of the secret never reached the server.
--
-- `secret_version` null now means the newest. The console and the MCP tool filled the number in themselves and never
-- offered a choice, so every stored number is cleared. A number sent to the API from now on is kept.
SET LOCAL ROLE locksmith_owner;

-- The one check on each table that asks for a version; its name was made by Postgres.
DO $$
DECLARE
    t text;
    c text;
BEGIN
    FOREACH t IN ARRAY ARRAY['mcp_servers', 'mcp_server_checks'] LOOP
        SELECT conname INTO STRICT c FROM pg_constraint
         WHERE conrelid = t::regclass AND contype = 'c'
           AND pg_get_constraintdef(oid) LIKE '%secret_version IS NOT NULL%';
        EXECUTE format('ALTER TABLE %I DROP CONSTRAINT %I', t, c);
    END LOOP;
END $$;

ALTER TABLE mcp_servers ADD CONSTRAINT mcp_servers_secret_header_check
    CHECK (auth <> 'secret_header' OR (header IS NOT NULL AND template IS NOT NULL));
ALTER TABLE mcp_server_checks ADD CONSTRAINT mcp_server_checks_secret_header_check
    CHECK (auth <> 'secret_header' OR (header IS NOT NULL AND template IS NOT NULL));

-- Every workspace's rows, so row-level security steps aside for the owner while they change.
ALTER TABLE mcp_servers NO FORCE ROW LEVEL SECURITY;
UPDATE mcp_servers SET secret_version = NULL WHERE secret_version IS NOT NULL;
ALTER TABLE mcp_servers FORCE ROW LEVEL SECURITY;

RESET ROLE;
