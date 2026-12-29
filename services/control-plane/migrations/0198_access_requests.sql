-- Asking for access (access requests, part 2): one kind of request, for up to ten secrets of one environment or for the
-- whole environment, by a user for themselves or by an agent.
--
-- * `draft`: an agent asked, and its user has not answered. A user who may use it themselves says yes; one who may not
--   sends it on. An agent with no user, and a user who asks for themselves, start at `open`.
-- * `open`: waits for whoever may give the access by hand: the project's admins and the workspace's owners and admins.
-- * A yes writes grants that carry the request's id (0197), and they end by themselves at `ends_at`. That an approved
--   request is over is read from the times, so no job has to run for it.
--
-- Nobody approves their own request. The check here holds it for every build; the one exception is an agent whose own
-- user has the access already (`basis` `own_agent`), and that agent never reaches more than its user.
--
-- `agent_id` and the secrets have no foreign key: a decided request says what it was about after they are gone. The
-- agent must not become null either, because the request would then read as its user's own.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE access_requests (
    id              uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id       text        NOT NULL DEFAULT new_public_id('acr') CHECK (public_id ~ '^acr_[A-Za-z0-9]{14}$'),
    org_id          uuid        NOT NULL REFERENCES orgs (id),
    project_id      uuid        NOT NULL,
    environment_id  uuid        NOT NULL,
    -- Also write new versions; otherwise use only. Agents use secrets and never change them.
    can_change      boolean     NOT NULL DEFAULT false,
    -- How long it is asked for. The yes may give less, never more.
    minutes         integer     NOT NULL CHECK (minutes BETWEEN 5 AND 43200),
    reason          text        NOT NULL CHECK (length(reason) BETWEEN 1 AND 500),
    -- Who it is for; with an agent, the agent's own user. Null for an agent that has none.
    user_id         uuid        REFERENCES users (id),
    agent_id        uuid,
    agent_name      text,
    -- The request this one asks more time for.
    extends_id      uuid,
    state           text        NOT NULL
                                CHECK (state IN ('draft', 'open', 'approved', 'denied', 'withdrawn', 'expired')),
    closes_at       timestamptz NOT NULL,
    sent_at         timestamptz,
    decided_by      uuid        REFERENCES users (id),
    decided_at      timestamptz,
    -- Why whoever approved it was allowed to.
    basis           text        CHECK (basis IN ('own_agent', 'project_admin', 'owner')),
    decision_note   text        NOT NULL DEFAULT '' CHECK (length(decision_note) <= 500),
    ends_at         timestamptz,
    -- Set when the access was taken away before `ends_at`.
    ended_at        timestamptz,
    ended_by        uuid        REFERENCES users (id),
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, project_id, environment_id)
        REFERENCES environments (org_id, project_id, id) ON DELETE CASCADE,
    CHECK (user_id IS NOT NULL OR agent_id IS NOT NULL),
    CHECK ((agent_id IS NULL) = (agent_name IS NULL)),
    CHECK (agent_id IS NULL OR NOT can_change),
    CHECK (state <> 'draft' OR (agent_id IS NOT NULL AND user_id IS NOT NULL)),
    CHECK ((state IN ('draft', 'open')) = (decided_at IS NULL)),
    CHECK ((state = 'approved') = (ends_at IS NOT NULL)),
    CHECK ((state = 'approved') = (basis IS NOT NULL)),
    CONSTRAINT access_requests_not_by_oneself
        CHECK (state <> 'approved' OR decided_by IS NULL OR user_id IS NULL OR decided_by <> user_id
               OR (basis = 'own_agent' AND agent_id IS NOT NULL))
);
CREATE UNIQUE INDEX access_requests_public_id_key ON access_requests (public_id);
CREATE INDEX access_requests_waiting_idx ON access_requests (org_id, closes_at) WHERE state IN ('draft', 'open');
CREATE INDEX access_requests_user_idx ON access_requests (org_id, user_id, id DESC);
CREATE INDEX access_requests_agent_idx ON access_requests (org_id, agent_id, id DESC) WHERE agent_id IS NOT NULL;
CREATE INDEX access_requests_project_idx ON access_requests (org_id, project_id, id DESC);

-- The secrets asked for, by the name they had then. None: every secret of the environment, new ones included.
CREATE TABLE access_request_items (
    org_id      uuid NOT NULL,
    request_id  uuid NOT NULL,
    secret_id   uuid NOT NULL,
    secret_name text NOT NULL,
    PRIMARY KEY (org_id, request_id, secret_id),
    FOREIGN KEY (org_id, request_id) REFERENCES access_requests (org_id, id) ON DELETE CASCADE
);

ALTER TABLE access_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE access_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON access_requests
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
ALTER TABLE access_request_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE access_request_items FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON access_request_items
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
-- What was asked for never changes after it was asked: a yes is for exactly that.
GRANT SELECT, INSERT, DELETE ON access_requests, access_request_items TO locksmith_app;
GRANT UPDATE (state, closes_at, sent_at, decided_by, decided_at, basis, decision_note, ends_at, ended_at, ended_by)
    ON access_requests TO locksmith_app;

CREATE TRIGGER keep_deleted_row BEFORE DELETE ON access_requests
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON access_request_items
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER register_public_id AFTER INSERT ON access_requests
    FOR EACH ROW EXECUTE FUNCTION register_public_id();
INSERT INTO erasure_rules (table_name, erase, why) VALUES
    ('access_requests', true, 'the workspace''s own data'),
    ('access_request_items', true, 'the workspace''s own data');

-- However the last grant of a request goes (ended on the request, removed on a grant's page, its secret or agent
-- deleted), the request says from then on that its access is over. The grants point at the request by id only: a
-- project brought back from its history may bring a grant back without it.
CREATE FUNCTION end_request_without_grants() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    UPDATE access_requests r SET ended_at = now()
     WHERE r.org_id = OLD.org_id AND r.id = OLD.request_id AND r.state = 'approved' AND r.ended_at IS NULL
       AND r.ends_at > now()
       AND NOT EXISTS (SELECT 1 FROM access_grants g WHERE g.org_id = r.org_id AND g.request_id = r.id)
       AND NOT EXISTS (SELECT 1 FROM agent_grants g WHERE g.org_id = r.org_id AND g.request_id = r.id);
    RETURN NULL;
END
$$;
CREATE TRIGGER end_request_without_grants AFTER DELETE ON access_grants
    FOR EACH ROW WHEN (OLD.request_id IS NOT NULL) EXECUTE FUNCTION end_request_without_grants();
CREATE TRIGGER end_request_without_grants AFTER DELETE ON agent_grants
    FOR EACH ROW WHEN (OLD.request_id IS NOT NULL) EXECUTE FUNCTION end_request_without_grants();

-- Who is told that a sent request waits, and at which step they come: the project's admins (3), then the workspace's
-- owners and admins (4). A build that knows who a user reports to replaces this function in its own migrations, as with
-- `secret_change_deciders()` (0147). The API's checks (`api/access_requests.rs`) must agree with it. Reads under the
-- caller's row-level security: the bound workspace's rows only.
CREATE FUNCTION access_request_approvers(request uuid) RETURNS TABLE (user_id uuid, step integer)
    LANGUAGE sql STABLE SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
    SELECT a.who, min(a.step) FROM access_requests r
      CROSS JOIN LATERAL (
          SELECT p.who, 3 AS step FROM project_admins(r.project_id) AS p (who)
          UNION ALL
          SELECT m.user_id, 4 FROM memberships m WHERE m.org_id = r.org_id AND m.role IN ('owner', 'admin')
      ) AS a (who, step)
     WHERE r.id = request AND a.who IS DISTINCT FROM r.user_id
     GROUP BY a.who
$$;
REVOKE ALL ON FUNCTION access_request_approvers(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION access_request_approvers(uuid) TO locksmith_app;

-- Told in the inbox and by email, in new workspaces and existing ones. Replaces the defaults function from 0192.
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
                     ('secret.change_bypassed'), ('access_request.opened'), ('access_request.sent'),
                     ('access_request.decided'))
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
    CROSS JOIN (VALUES ('access_request.opened'), ('access_request.sent'), ('access_request.decided')) AS k (kind)
    CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
    ON CONFLICT (org_id, kind, channel) DO NOTHING;
ALTER TABLE notification_rules FORCE ROW LEVEL SECURITY;
ALTER TABLE orgs FORCE ROW LEVEL SECURITY;

RESET ROLE;
