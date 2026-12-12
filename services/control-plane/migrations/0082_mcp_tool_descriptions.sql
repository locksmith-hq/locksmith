-- Self-host trial 6: an admin reviewing an MCP server's tools could not see what a tool says it does, only that its
-- description changed. Keep the description itself (owner decision 2026-12-12), as the gateway last saw it in the
-- server's `tools/list`: at most 2000 characters, no control characters, replaced on every refresh. The digest still
-- decides when a tool changed and goes back to unreviewed. The text is the server's, untrusted: shown as plain text.
ALTER TABLE mcp_server_tools
    ADD COLUMN description text
        CHECK (char_length(description) <= 2000 AND description !~ '[[:cntrl:]]');
