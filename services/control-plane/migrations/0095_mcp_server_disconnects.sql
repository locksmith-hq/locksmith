-- An MCP server that agents keep failing to reach is told to its owners and admins in the inbox and by email (owner
-- decisions 2026-12-14): no scheduled checks, and never for one error. The gateway counts the calls of agents with
-- access that could not reach the server (the connection failed or timed out, or the server answered HTTP 499 or
-- above) and the calls that worked, and reports them to the control plane, at most once every 30 seconds while the
-- server fails and never while it works. The server is disconnected, and its owners and admins told, only when at
-- least 3 calls failed over at least a minute, with no gap of 10 minutes between failures, and they were at least
-- half the calls counted. A working call, a tool list, a working Check now or a saved change ends it. Check now and
-- the daily re-check show their answer on the server but never disconnect it.
--
-- `link_failures` and `link_calls` count the failed and all calls of the current run of failures, which began at
-- `link_failing_since`; `link_failed_at` is its last failure. They reset when the server works again.
--
-- `disconnected_at` is when the server was found failing as above; it clears when a check, a new credential or an
-- agent's call works again. The trigger clears it and the counts whenever the status becomes `ok` or unknown, whoever
-- writes it, so no writer can leave them stale.
--
-- `disconnect_alerted_at` is when owners and admins were last told this server disconnected. A server that keeps
-- dropping out is told about at most once every six hours (`audit::mcp_server_link_changed`), and its reconnect only
-- when that disconnect was told, so a flapping server does not send an urgent email every few minutes.
--
-- `mcp.server_reconnected` is the ledger kind written when a disconnected server works again. It reaches owners and
-- admins in the inbox by default (no email: the fix is done). Replaces the defaults function from 0094, keeping
-- every row it wrote. The disconnect itself is the `mcp.server_needs_attention` kind of 0094, with reason
-- `disconnected`, so it keeps that kind's rules (inbox and email).
SET LOCAL ROLE locksmith_owner;

ALTER TABLE mcp_servers
    ADD COLUMN disconnected_at timestamptz,
    ADD COLUMN disconnect_alerted_at timestamptz,
    ADD COLUMN link_failures integer NOT NULL DEFAULT 0,
    ADD COLUMN link_calls integer NOT NULL DEFAULT 0,
    ADD COLUMN link_failing_since timestamptz,
    ADD COLUMN link_failed_at timestamptz,
    ADD CONSTRAINT mcp_servers_link_counts CHECK (link_failures >= 0 AND link_calls >= link_failures);

CREATE FUNCTION mcp_server_link() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    IF NEW.check_outcome = 'ok' OR NEW.check_outcome IS NULL THEN
        NEW.disconnected_at := NULL;
        NEW.link_failures := 0;
        NEW.link_calls := 0;
        NEW.link_failing_since := NULL;
        NEW.link_failed_at := NULL;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER mcp_server_link BEFORE UPDATE OF check_outcome, checked_at ON mcp_servers
    FOR EACH ROW EXECUTE FUNCTION mcp_server_link();

CREATE OR REPLACE FUNCTION notification_defaults_for_org() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    INSERT INTO notification_rules (org_id, kind, channel, audience, enabled)
        SELECT NEW.id, k.kind, c.channel, 'owner', c.channel = 'inbox'
        FROM (VALUES ('relay.denied'), ('git.denied'), ('grant.revoked'), ('agent.deleted'), ('agents.resumed'),
                     ('workspace.held'), ('workspace.released'), ('mcp.server_reconnected'))
            AS k (kind)
        CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
        ON CONFLICT (org_id, kind, channel) DO NOTHING;
    INSERT INTO notification_rules (org_id, kind, channel, audience, enabled)
        SELECT NEW.id, k.kind, c.channel, 'owner', c.channel IN ('inbox', 'email')
        FROM (VALUES ('honey.triggered'), ('agents.paused'), ('session.revoked'), ('auth.sign_in_pass.given'),
                     ('binding.pinned'), ('security.alert'), ('audit_stream.failing'), ('certificate.expiring'),
                     ('agent.quarantined'), ('mcp.server_needs_attention'))
            AS k (kind)
        CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
        ON CONFLICT (org_id, kind, channel) DO NOTHING;
    INSERT INTO notification_cursors (org_id) VALUES (NEW.id) ON CONFLICT (org_id) DO NOTHING;
    RETURN NULL;
END
$$;

RESET ROLE;

-- Existing orgs. The bootstrap login sees every row; a later run as locksmith_owner sees none under FORCE RLS and
-- changes nothing.
INSERT INTO notification_rules (org_id, kind, channel, audience, enabled)
    SELECT o.id, 'mcp.server_reconnected', c.channel, 'owner', c.channel = 'inbox'
    FROM orgs o
    CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
    ON CONFLICT (org_id, kind, channel) DO NOTHING;
