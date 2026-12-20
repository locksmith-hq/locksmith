-- Sync failure alerts (easier integrations, slice S6d). A sync that failed and will not be tried again on its own
-- writes the ledger's `integration.sync_failing` once, and the workspace's owners and admins are told in the inbox
-- and by email. `failure_alerted` remembers that the alert went out, so retries and later failed runs stay quiet
-- until a run works again. New workspaces get the rule, and existing ones too. Replaces the defaults function from
-- 0119, keeping every row it wrote.
ALTER TABLE integration_syncs ADD COLUMN failure_alerted boolean NOT NULL DEFAULT false;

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
                     ('agent.approval_decided'), ('project.restored'), ('integration.sync_failing'))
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
    SELECT o.id, 'integration.sync_failing', c.channel, 'owner', c.channel IN ('inbox', 'email')
    FROM orgs o
    CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
    ON CONFLICT (org_id, kind, channel) DO NOTHING;
ALTER TABLE notification_rules FORCE ROW LEVEL SECURITY;
ALTER TABLE orgs FORCE ROW LEVEL SECURITY;

RESET ROLE;
