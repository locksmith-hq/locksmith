-- Self-host trial 7: a tool whose description changed is held until someone reviews it again, but the review showed
-- only the new text. Keep what the tool said before its last change, so the review shows the old text next to the
-- new. Set from `description` when the digest changes; the server's words, untrusted: shown as plain text.
ALTER TABLE mcp_server_tools
    ADD COLUMN previous_description text
        CHECK (char_length(previous_description) <= 2000 AND previous_description !~ '[\x01-\x1f\x7f-\x9f]');
