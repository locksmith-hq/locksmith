-- Smith MCP requests and approvals (owner decisions 2026-12-14 and 2026-12-15).
--
-- Requests (`mcp_requests`, migration 0074) take a third kind and two new parts:
--
-- * `call`: an agent called a tool whose rule waits for a person (`approve`). The gateway refuses the call at once (an
--   MCP client gives up long before a person answers) and records the ask; an owner, an admin or the server's
--   stewards approve or deny it. Approving gives a pass until `pass_until`: for that exact call (`approve_scope`
--   `call`, the arguments' SHA-256 in `args_sha256`, used once: `spent_at`) or for any call of that tool by that agent
--   (`tool`). The agent calls again and the gateway lets the call through. A call ask is the rule it would take, in a
--   rule's own columns (the agent, the one tool, `allow`), and it is the agent's person's ask (`requested_by`): a
--   service agent has no person and asks nothing. `args_preview` holds the arguments' names and short values, with
--   anything that looks like a credential masked, for the person deciding; never the full arguments.
-- * `dedupe_key`: two people (or one agent twice) asking for the same thing while it is open share one request. The
--   first asker is `requested_by`; the others are in `mcp_request_askers`, and everyone who asked is told the answer.
--   Nobody who asked can decide it.
-- * `connected`: an approved request for a new server, once an owner or admin has connected it, so the people who
--   asked are told it is ready.
--
-- Agent sign-in length (owner decision 2026-12-15): an MCP client's sign-in (the OAuth refresh token, the agent's
-- enrollment secret) ends a set number of days after the person signed the agent in, counted from sign-in, not from
-- the last use. Owners and admins pick one of the standard periods: 30, 60, 90 (the default), 180 or 365 days
-- (`orgs.agent_sign_in_days`); nothing shorter than a month. `agents.signed_in_until` is set at each sign-in; the agent's person is told 7 days
-- before it ends (`sign_in_reminded_at`). Agents enrolled with a registration secret (`smith login --agent`, service
-- agents) have no end, as before. Agents signed in before this migration get the default from now.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE mcp_requests DROP CONSTRAINT mcp_requests_kind_check;
ALTER TABLE mcp_requests ADD CONSTRAINT mcp_requests_kind_check CHECK (kind IN ('server', 'access', 'call'));
ALTER TABLE mcp_requests DROP CONSTRAINT mcp_requests_state_check;
ALTER TABLE mcp_requests ADD CONSTRAINT mcp_requests_state_check
    CHECK (state IN ('open', 'approved', 'denied', 'withdrawn', 'expired', 'connected'));

ALTER TABLE mcp_requests
    ADD COLUMN dedupe_key    text        CHECK (length(dedupe_key) BETWEEN 1 AND 600),
    ADD COLUMN args_sha256   text        CHECK (args_sha256 ~ '^[0-9a-f]{64}$'),
    ADD COLUMN args_preview  jsonb       CHECK (jsonb_typeof(args_preview) = 'object'
                                                AND length(args_preview::text) <= 4000),
    ADD COLUMN approve_scope text        CHECK (approve_scope IN ('call', 'tool')),
    ADD COLUMN pass_until    timestamptz,
    ADD COLUMN spent_at      timestamptz,
    ADD COLUMN connected_at  timestamptz;

ALTER TABLE mcp_requests ADD CONSTRAINT mcp_requests_call_check CHECK (
    kind <> 'call' OR (server_id IS NOT NULL AND subject_kind = 'agent' AND tools = 'named'
                       AND cardinality(tool_names) = 1 AND effect = 'allow' AND args_sha256 IS NOT NULL
                       AND catalog_key IS NULL AND url IS NULL));
-- A pass only on an approved call ask, and one with an end.
ALTER TABLE mcp_requests ADD CONSTRAINT mcp_requests_pass_check CHECK (
    (pass_until IS NULL AND approve_scope IS NULL) OR (kind = 'call' AND pass_until IS NOT NULL
                                                         AND approve_scope IS NOT NULL));
ALTER TABLE mcp_requests ADD CONSTRAINT mcp_requests_spent_check CHECK (spent_at IS NULL OR approve_scope = 'call');
ALTER TABLE mcp_requests ADD CONSTRAINT mcp_requests_connected_check CHECK (
    (state = 'connected') = (connected_at IS NOT NULL) AND (state <> 'connected' OR kind = 'server'));

-- One open request per thing asked for.
CREATE UNIQUE INDEX mcp_requests_open_dedupe_key ON mcp_requests (org_id, dedupe_key)
    WHERE state = 'open' AND dedupe_key IS NOT NULL;
-- The gateway's pass lookup.
CREATE INDEX mcp_requests_pass_idx ON mcp_requests (org_id, server_id, agent_id)
    WHERE kind = 'call' AND state = 'approved';

-- Everyone else who asked for an open request, with their own reason.
CREATE TABLE mcp_request_askers (
    org_id      uuid        NOT NULL REFERENCES orgs (id),
    request_id  uuid        NOT NULL,
    user_id     uuid        NOT NULL,
    reason      text        NOT NULL DEFAULT '' CHECK (length(reason) <= 500),
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (request_id, user_id),
    FOREIGN KEY (request_id) REFERENCES mcp_requests (id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, user_id) REFERENCES memberships (org_id, user_id) ON DELETE CASCADE
);
CREATE INDEX mcp_request_askers_user_idx ON mcp_request_askers (org_id, user_id);

ALTER TABLE mcp_request_askers ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_request_askers FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mcp_request_askers
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, DELETE ON mcp_request_askers TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON mcp_request_askers
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

-- Agent sign-in length.
ALTER TABLE orgs ADD COLUMN agent_sign_in_days integer NOT NULL DEFAULT 90
    CHECK (agent_sign_in_days IN (30, 60, 90, 180, 365));
ALTER TABLE agents
    ADD COLUMN signed_in_until     timestamptz,
    ADD COLUMN sign_in_reminded_at timestamptz;
CREATE INDEX agents_sign_in_ending_idx ON agents (org_id, signed_in_until)
    WHERE signed_in_until IS NOT NULL AND sign_in_reminded_at IS NULL;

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
                     ('mcp.request_decided'), ('agent.sign_in_ending'))
            AS k (kind)
        CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
        ON CONFLICT (org_id, kind, channel) DO NOTHING;
    INSERT INTO notification_cursors (org_id) VALUES (NEW.id) ON CONFLICT (org_id) DO NOTHING;
    RETURN NULL;
END
$$;

-- Existing rows. An upgrade runs this as locksmith_owner, which FORCE RLS shows no rows with no org bound: as in 0079,
-- FORCE is off for these writes and back on after them, in this transaction.
ALTER TABLE agents NO FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_oauth_codes NO FORCE ROW LEVEL SECURITY;
ALTER TABLE notification_rules NO FORCE ROW LEVEL SECURITY;
ALTER TABLE orgs NO FORCE ROW LEVEL SECURITY;

-- Agents an MCP client signed in: the default length, from now. Only where that sign-in is still the agent's
-- enrollment: the code exchange and a reset of the registration secret are the only writes that move
-- `agents.updated_at`, both with the transaction's now(), so an agent reset to a registration secret after its last
-- code was used has a later `updated_at` and keeps no end.
UPDATE agents a SET signed_in_until = now() + interval '90 days'
    WHERE EXISTS (SELECT 1 FROM agent_oauth_codes o
                   WHERE o.agent_id = a.id AND o.used_at IS NOT NULL AND o.used_at >= a.updated_at);

-- The new kinds for existing workspaces, in the inbox and by email.
INSERT INTO notification_rules (org_id, kind, channel, audience, enabled)
    SELECT o.id, k.kind, c.channel, 'owner', c.channel IN ('inbox', 'email')
    FROM orgs o
    CROSS JOIN (VALUES ('mcp.request_opened'), ('mcp.request_decided'), ('agent.sign_in_ending')) AS k (kind)
    CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
    ON CONFLICT (org_id, kind, channel) DO NOTHING;

ALTER TABLE agents FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_oauth_codes FORCE ROW LEVEL SECURITY;
ALTER TABLE notification_rules FORCE ROW LEVEL SECURITY;
ALTER TABLE orgs FORCE ROW LEVEL SECURITY;

RESET ROLE;
