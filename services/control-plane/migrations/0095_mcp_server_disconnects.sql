-- A broken MCP server shows before anyone calls it (owner request 2026-12-14): servers are checked on a schedule,
-- every 15 minutes by default (LOCKSMITH_MCP_CHECK_MINUTES) instead of once a day, and a server that fails two
-- checks in a row is disconnected: owners and admins are told, and told again when it works.
--
-- `check_failures` counts the failed checks since the last one that worked. `disconnected_at` is when the second
-- failure in a row made the server disconnected; it clears when a check, a new credential or an agent's tool list
-- works again. The trigger keeps both in step with `check_outcome` and `checked_at`, whoever writes them, so no
-- writer can leave a stale streak. A server whose secret is gone (`secret_unavailable`) is not called disconnected:
-- deleting the secret already told owners and admins (migration 0094).
--
-- `disconnect_alerted_at` is when owners and admins were last told this server disconnected. A server that keeps
-- dropping out is told about at most once every six hours (`audit::mcp_server_link_changed`), and its reconnect only
-- when that disconnect was told, so a flapping server does not send an urgent email every half hour.
--
-- `mcp.server_reconnected` is the ledger kind written when a disconnected server works again. It reaches owners and
-- admins in the inbox by default (no email: the fix is done). Replaces the defaults function from 0094, keeping
-- every row it wrote. The disconnect itself is the `mcp.server_needs_attention` kind of 0094, with reason
-- `disconnected`, so it keeps that kind's rules (inbox and email).
SET LOCAL ROLE locksmith_owner;

ALTER TABLE mcp_servers
    ADD COLUMN check_failures  smallint    NOT NULL DEFAULT 0 CHECK (check_failures >= 0),
    ADD COLUMN disconnected_at timestamptz,
    ADD COLUMN disconnect_alerted_at timestamptz;

CREATE FUNCTION mcp_server_check_streak() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    IF NEW.check_outcome IS NOT DISTINCT FROM OLD.check_outcome
       AND NEW.checked_at IS NOT DISTINCT FROM OLD.checked_at THEN
        RETURN NEW;
    END IF;
    IF NEW.check_outcome = 'ok' OR NEW.check_outcome IS NULL THEN
        NEW.check_failures := 0;
        NEW.disconnected_at := NULL;
    ELSIF NEW.checked_at IS NOT NULL AND (OLD.checked_at IS NULL OR NEW.checked_at > OLD.checked_at) THEN
        -- A newer failed check (a timestamp moved back is a repair, not a check). Capped so a server that stays
        -- down for years never overflows.
        NEW.check_failures := least(OLD.check_failures + 1, 10000);
        IF NEW.check_failures >= 2 AND OLD.disconnected_at IS NULL
           AND NEW.check_outcome <> 'secret_unavailable' THEN
            NEW.disconnected_at := now();
        END IF;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER mcp_server_check_streak BEFORE UPDATE OF check_outcome, checked_at ON mcp_servers
    FOR EACH ROW EXECUTE FUNCTION mcp_server_check_streak();

-- A new server, or one turned back on, is due at once: the pass finds when each of its servers is next due.
CREATE OR REPLACE FUNCTION mcp_server_check_enqueue() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    INSERT INTO mcp_server_check_jobs AS j (org_id, due_at)
        VALUES (NEW.org_id, now())
        ON CONFLICT (org_id) DO UPDATE SET due_at = least(coalesce(j.due_at, now()), now());
    RETURN NULL;
END
$$;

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
-- Orgs queued a day ahead under the daily re-check are due now, so the new interval starts at once.
UPDATE mcp_server_check_jobs SET due_at = now() WHERE due_at IS NOT NULL;
