-- An MCP server that stops answering is reported at once (owner decisions 2026-12-14): no scheduled checks. The
-- moment an agent that has access to a server cannot reach it, the gateway tells the control plane, the server is
-- disconnected and its owners and admins are told in the inbox and by email. Check now in the console, a saved
-- change and an agent's working tool list update it too, and the first answer that works ends the disconnect.
--
-- `disconnected_at` is when a failed check or agent call disconnected a server that worked; it clears when a check,
-- a new credential or an agent's tool list works again. The trigger keeps it in step with `check_outcome` and
-- `checked_at`, whoever writes them, so no writer can leave it stale. A server whose secret is gone
-- (`secret_unavailable`) is not called disconnected: deleting the secret already told owners and admins (migration
-- 0094).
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
    ADD COLUMN disconnect_alerted_at timestamptz;

CREATE FUNCTION mcp_server_link() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    IF NEW.check_outcome IS NOT DISTINCT FROM OLD.check_outcome
       AND NEW.checked_at IS NOT DISTINCT FROM OLD.checked_at THEN
        RETURN NEW;
    END IF;
    IF NEW.check_outcome = 'ok' OR NEW.check_outcome IS NULL THEN
        NEW.disconnected_at := NULL;
    ELSIF NEW.checked_at IS NOT NULL AND (OLD.checked_at IS NULL OR NEW.checked_at > OLD.checked_at)
          AND OLD.disconnected_at IS NULL AND NEW.check_outcome <> 'secret_unavailable' THEN
        -- A newer failure (a timestamp moved back is a repair, not a check).
        NEW.disconnected_at := now();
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
