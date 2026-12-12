-- Self-host trial 6: an admin reviewing an MCP server's tools could not see what a tool says it does, only that its
-- description changed. Keep the description itself (owner decision 2026-12-12), as the gateway last saw it in the
-- server's `tools/list`: at most 2000 characters, no control characters, replaced on every refresh. The digest still
-- decides when a tool changed and goes back to unreviewed. The text is the server's, untrusted: shown as plain text.
ALTER TABLE mcp_server_tools
    ADD COLUMN description text
        -- The control characters by code point (C0, DEL, C1), as Rust's `char::is_control`: a locale's [[:cntrl:]]
        -- can also match U+2028/U+2029, which the API lets through, and one refused row would fail the whole report.
        CHECK (char_length(description) <= 2000 AND description !~ '[\x01-\x1f\x7f-\x9f]');
