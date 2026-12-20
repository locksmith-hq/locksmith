-- Agent data model v2, slice V6 (roadmap docs/design/agent-data-model-v2.md, owner decisions DM-1..DM-6, 2026-12-19):
-- a person says yes to one action of an agent.
--
-- A limits rule (V5) whose effect is `approve` holds a matching relay call: the gateway refuses it at once (an agent's
-- client gives up long before a person answers) and asks the control plane, which opens an approval here. A person
-- approves or denies it; approving gives a pass until `pass_until`, for that exact call (`approve_scope`
-- `call`, matched by `payload_sha256`, used once: `spent_at`) or for any call the same rule holds (`rule`, matched by
-- `rule_sha256`). The agent calls again and the gateway lets the call through. Public id `apv_`.
--
-- * `secret_id` names the key a relay approval is about; `mcp_server_id` and `tool` name an MCP tool call. Exactly
--   one of the two. (MCP tool calls held by a server's rules still ask through `mcp_requests` kind `call`, 0097, until
--   the paid build's request pages read this table.)
-- * `requested_by`: the person of a user's agent, who is told the answer. A service agent's ask has no person. The
--   people who may decide are the people who may change the agent's limits (owners, admins and the agent's own
--   people): whoever can take a limit off can let one call through.
-- * `operation_id`: the agent's idempotency key, else the gateway's (the payload's hash and the key's id): one open approval per agent
--   and operation.
-- * `preview`: the method, host and path for the person deciding. Never a header or the body: the payload is known
--   by its hash only.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE agent_approvals (
    id             uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id      text        NOT NULL DEFAULT new_public_id('apv') CHECK (public_id ~ '^apv_[A-Za-z0-9]{14}$'),
    org_id         uuid        NOT NULL REFERENCES orgs (id),
    agent_id       uuid        NOT NULL,
    session_id     uuid,
    requested_by   uuid,
    secret_id      uuid,
    grant_id       uuid,
    mcp_server_id  uuid,
    tool           text        CHECK (tool ~ '^[A-Za-z0-9_.-]{1,128}$'),
    operation_id   text        NOT NULL CHECK (length(operation_id) BETWEEN 1 AND 128),
    payload_sha256 text        NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    rule_sha256    text        CHECK (rule_sha256 ~ '^[0-9a-f]{64}$'),
    preview        jsonb       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(preview) = 'object'
                                                            AND length(preview::text) <= 4000),
    state          text        NOT NULL DEFAULT 'open'
                               CHECK (state IN ('open', 'approved', 'denied', 'expired', 'withdrawn')),
    approve_scope  text        CHECK (approve_scope IN ('call', 'rule')),
    decided_by     uuid,
    decided_at     timestamptz,
    decision_note  text        NOT NULL DEFAULT '' CHECK (length(decision_note) <= 500),
    pass_until     timestamptz,
    spent_at       timestamptz,
    expires_at     timestamptz NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, secret_id) REFERENCES secrets (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, mcp_server_id) REFERENCES mcp_servers (org_id, id) ON DELETE CASCADE,
    -- A key, or one tool of one MCP server.
    CHECK ((secret_id IS NOT NULL) <> (mcp_server_id IS NOT NULL)),
    CHECK ((mcp_server_id IS NULL) = (tool IS NULL)),
    -- A pass only on an approved approval, and one with an end; one by rule names its rule.
    CHECK ((state = 'approved') = (approve_scope IS NOT NULL AND pass_until IS NOT NULL)),
    CHECK (approve_scope IS DISTINCT FROM 'rule' OR rule_sha256 IS NOT NULL),
    CHECK (spent_at IS NULL OR approve_scope = 'call'),
    CHECK ((state = 'open') = (decided_at IS NULL))
);
CREATE UNIQUE INDEX agent_approvals_public_id_key ON agent_approvals (public_id);
-- One open approval per agent and operation.
CREATE UNIQUE INDEX agent_approvals_open_operation_key ON agent_approvals (org_id, agent_id, operation_id)
    WHERE state = 'open';
-- The gateway's pass lookup, and the open count per agent.
CREATE INDEX agent_approvals_pass_idx ON agent_approvals (org_id, agent_id, secret_id)
    WHERE state = 'approved' AND spent_at IS NULL;
CREATE INDEX agent_approvals_open_idx ON agent_approvals (org_id, created_at DESC) WHERE state = 'open';
CREATE INDEX agent_approvals_agent_idx ON agent_approvals (org_id, agent_id, created_at DESC);

ALTER TABLE agent_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_approvals FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON agent_approvals
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, DELETE ON agent_approvals TO locksmith_app;
GRANT UPDATE (state, approve_scope, decided_by, decided_at, decision_note, pass_until, spent_at)
    ON agent_approvals TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON agent_approvals
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER register_public_id AFTER INSERT ON agent_approvals
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

-- The people who decide are told when an agent asks, and the person who asked is told the answer: in the inbox and by
-- email, for new workspaces and existing ones.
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
                     ('agent.approval_decided'))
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
    CROSS JOIN (VALUES ('agent.approval_requested'), ('agent.approval_decided')) AS k (kind)
    CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
    ON CONFLICT (org_id, kind, channel) DO NOTHING;
ALTER TABLE notification_rules FORCE ROW LEVEL SECURITY;
ALTER TABLE orgs FORCE ROW LEVEL SECURITY;

RESET ROLE;
