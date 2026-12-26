-- Approval policies: a change to a secret, or an agent's held call, may need more than one approval (roadmap
-- docs/design/approval-policies.md). This build has no policy: one approval decides. A build that has them replaces these
-- functions in its own migrations, as with `secret_change_deciders()` (0147) and `agent_calls_routed()` (0191).
--
-- * `secret_change_by_policy(change)`: a policy names who approves the change, so workspace owners and admins are told of it
--   only when `secret_change_deciders()` names them.
-- * `agent_call_may_approve(approval, user)`: the policy lets this user give an approval now. Asked besides every other
--   check of the API, never in place of one.
-- * `agent_call_approve(approval, user, note)`: records the user's approval with their note, and answers whether it was the
--   last one needed (`complete`) and the notes of all who approved (`notes`), which the decided call keeps. The call
--   waits on while it was not the last. Called with the approval locked, after the checks.
-- * `agent_call_approvals(approval)`: how many approvals the call needs, and how many it has.
--
-- All read under the caller's row-level security: the bound workspace's rows only. The notifications are the ledger's
-- `secret.change_approval_given` and `secret.change_bypassed`, for new workspaces and existing ones; the defaults function
-- replaces the one from 0177 and keeps every row it wrote.
SET LOCAL ROLE locksmith_owner;

CREATE FUNCTION secret_change_by_policy(change uuid) RETURNS boolean
    LANGUAGE sql STABLE SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$ SELECT false $$;

CREATE FUNCTION agent_call_may_approve(approval uuid, voter uuid) RETURNS boolean
    LANGUAGE sql STABLE SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$ SELECT true $$;

CREATE FUNCTION agent_call_approve(approval uuid, voter uuid, note text, OUT complete boolean, OUT notes text)
    LANGUAGE sql VOLATILE SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$ SELECT true, note $$;

CREATE FUNCTION agent_call_approvals(approval uuid, OUT needed integer, OUT given integer)
    LANGUAGE sql STABLE SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$ SELECT 1, 0 $$;

REVOKE ALL ON FUNCTION secret_change_by_policy(uuid), agent_call_may_approve(uuid, uuid),
    agent_call_approve(uuid, uuid, text), agent_call_approvals(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secret_change_by_policy(uuid), agent_call_may_approve(uuid, uuid),
    agent_call_approve(uuid, uuid, text), agent_call_approvals(uuid) TO locksmith_app;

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
                     ('rotation.failed'), ('rotation.old_value_kept'), ('rotation.due'),
                     ('notification_channel.failing'), ('secret.change_approval_given'),
                     ('secret.change_bypassed'))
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
    CROSS JOIN (VALUES ('secret.change_approval_given'), ('secret.change_bypassed')) AS k (kind)
    CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
    ON CONFLICT (org_id, kind, channel) DO NOTHING;
ALTER TABLE notification_rules FORCE ROW LEVEL SECURITY;
ALTER TABLE orgs FORCE ROW LEVEL SECURITY;

RESET ROLE;
