-- An MCP server that stopped working for a reason someone must fix, such as its secret being deleted, reaches the
-- workspace like any other notification. `mcp.server_needs_attention` names the server (`server_id`) and why
-- (`reason`). New and existing workspaces get the default rule, the inbox and email, like `security.alert`; the
-- fan-out tells admins as well as owners for this kind, since either can pick a new secret. Replaces the defaults
-- function from 0092, keeping every row it wrote.
SET LOCAL ROLE locksmith_owner;

CREATE OR REPLACE FUNCTION notification_defaults_for_org() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    INSERT INTO notification_rules (org_id, kind, channel, audience, enabled)
        SELECT NEW.id, k.kind, c.channel, 'owner', c.channel = 'inbox'
        FROM (VALUES ('relay.denied'), ('git.denied'), ('grant.revoked'), ('agent.deleted'), ('agents.resumed'),
                     ('workspace.held'), ('workspace.released'))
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
-- adds nothing.
INSERT INTO notification_rules (org_id, kind, channel, audience, enabled)
    SELECT o.id, k.kind, c.channel, 'owner', c.channel IN ('inbox', 'email')
    FROM orgs o
    CROSS JOIN (VALUES ('mcp.server_needs_attention')) AS k (kind)
    CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
    ON CONFLICT (org_id, kind, channel) DO NOTHING;
