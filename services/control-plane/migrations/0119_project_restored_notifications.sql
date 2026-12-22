-- Point-in-time recovery, slice P4 (locksmith-roadmap docs/design/point-in-time-recovery.md, decision RC-7): every
-- restore of a project to an earlier moment tells the workspace's owners, in the inbox and by email, from the ledger's
-- `project.restored` (written by a paid build's restore). New workspaces get the rules, and existing ones too.
SET LOCAL ROLE locksmith_owner;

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
                     ('agent.quarantined'), ('mcp.server_needs_attention'), ('mcp.request_opened'),
                     ('mcp.request_decided'), ('agent.sign_in_ending'), ('agent.approval_requested'),
                     ('agent.approval_decided'), ('project.restored'))
            AS k (kind)
        CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
        ON CONFLICT (org_id, kind, channel) DO NOTHING;
    INSERT INTO notification_cursors (org_id) VALUES (NEW.id) ON CONFLICT (org_id) DO NOTHING;
    RETURN NULL;
END
$$;

ALTER TABLE notification_rules NO FORCE ROW LEVEL SECURITY;
ALTER TABLE orgs NO FORCE ROW LEVEL SECURITY;
INSERT INTO notification_rules (org_id, kind, channel, audience, enabled)
    SELECT o.id, 'project.restored', c.channel, 'owner', c.channel IN ('inbox', 'email')
    FROM orgs o
    CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
    ON CONFLICT (org_id, kind, channel) DO NOTHING;
ALTER TABLE notification_rules FORCE ROW LEVEL SECURITY;
ALTER TABLE orgs FORCE ROW LEVEL SECURITY;

RESET ROLE;
