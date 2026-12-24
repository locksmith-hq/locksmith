-- When an agent last used an MCP server through the gateway (owner request 2026-12-24). The API sets it when the gateway
-- records a tool call it is about to send, or a skill an agent loaded or read a file of, at most once a minute per
-- server; the console shows it as "Last used" in Smith MCP. Refused calls, tool lists and checks are not a use. NULL
-- until the first use after this migration. `locksmith_app` already updates `mcp_servers` (migration 0074).
SET LOCAL ROLE locksmith_owner;

ALTER TABLE mcp_servers ADD COLUMN last_used_at timestamptz;

RESET ROLE;
