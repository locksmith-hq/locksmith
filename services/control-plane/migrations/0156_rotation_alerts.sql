-- Rotation alerts. A paid build that replaces stored secrets on a schedule writes the ledger's `rotation.failed`,
-- `rotation.old_value_kept` and `rotation.due`; owners, admins and the project's admins are told in the inbox and by
-- email, in new workspaces and existing ones. Replaces the defaults function from 0146, keeping every row it wrote.
SET LOCAL ROLE locksmith_owner;

-- The project's admins, given the role directly or through a group. Reads under the caller's row-level security: the
-- bound workspace's rows only.
CREATE FUNCTION project_admins(project uuid) RETURNS SETOF uuid
    LANGUAGE sql STABLE SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
    SELECT DISTINCT coalesce(m.user_id, g.user_id)
      FROM project_members m
      LEFT JOIN group_members g ON g.org_id = m.org_id AND g.group_id = m.group_id
     WHERE m.project_id = project AND m.role = 'admin' AND coalesce(m.user_id, g.user_id) IS NOT NULL
$$;
REVOKE ALL ON FUNCTION project_admins(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION project_admins(uuid) TO locksmith_app;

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
                     ('agent.approval_decided'), ('project.restored'), ('integration.sync_failing'),
                     ('lease.cleanup_failed'), ('secret.change_requested'), ('secret.change_decided'),
                     ('rotation.failed'), ('rotation.old_value_kept'), ('rotation.due'))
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
    SELECT o.id, k.kind, c.channel, 'owner', c.channel IN ('inbox', 'email')
    FROM orgs o
    CROSS JOIN (VALUES ('rotation.failed'), ('rotation.old_value_kept'), ('rotation.due')) AS k (kind)
    CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
    ON CONFLICT (org_id, kind, channel) DO NOTHING;
ALTER TABLE notification_rules FORCE ROW LEVEL SECURITY;
ALTER TABLE orgs FORCE ROW LEVEL SECURITY;

RESET ROLE;
