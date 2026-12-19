-- Questions from a server (Smith MCP elicitation, roadmap design smith-mcp-elicitation-and-skills, ES-2 and ES-3).
--
-- A server on MCP 2026-07-28 can ask the agent's user something mid-call. The gateway passes forms on by default
-- (`input_forms`) and links only when `input_links` is on and the link's host matches one of `input_link_domains`
-- (`example.com` or `*.example.com`, at most 50). A skill whose files change at will (`dynamic`, no digests to check)
-- is served only with `dynamic_skills` on. Owners, admins and the server's stewards change them.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE mcp_servers
    ADD COLUMN input_forms boolean NOT NULL DEFAULT true,
    ADD COLUMN input_links boolean NOT NULL DEFAULT false,
    ADD COLUMN input_link_domains text[] NOT NULL DEFAULT '{}'
        CHECK (cardinality(input_link_domains) <= 50),
    ADD COLUMN dynamic_skills boolean NOT NULL DEFAULT false;
