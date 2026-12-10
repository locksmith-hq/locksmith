-- Every platform agent is an agent of its own (roadmap docs/design/workload-authorization-grant.md, slice W3).
--
-- A `wag` workload identity only says which platform account the workspace trusts: it is not an agent and names none
-- (owner, 2026-12-10). Each platform agent that signs in through it is an agent in the workspace, created on its first
-- grant and named after the grant's `nickname`, so it can be blocked, audited and given access on its own.
--
-- What a new platform agent starts with is set on the identity (owner, 2026-12-10): `platform_access` lists projects,
-- or one environment of a project, and the first grant gives the new agent a project grant (`agent_scope_grants`) for
-- each. Later changes to the list do not change agents that already exist.
--
-- `workload_identities.agent_id` becomes optional: required for `github` and `oidc`, absent for `wag` (checked for new
-- rows; a `wag` row written before this migration keeps its agent, which is no longer used).
--
-- `platform_agents` maps a platform agent (the grant's `iss` and `sub`, the draft's agent identifier) to its Locksmith
-- agent, with the ids the grant carried for display. Deleting the agent deletes the mapping (and keeps it in
-- `deleted_rows`); the platform agent then gets a new agent on its next grant.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE workload_identities ALTER COLUMN agent_id DROP NOT NULL;
ALTER TABLE workload_identities ADD CONSTRAINT workload_identities_agent_check
    CHECK ((issuer_kind = 'wag') = (agent_id IS NULL)) NOT VALID;

CREATE TABLE platform_access (
    id                   uuid        PRIMARY KEY DEFAULT uuidv7(),
    org_id               uuid        NOT NULL REFERENCES orgs (id),
    workload_identity_id uuid        NOT NULL,
    project_id           uuid        NOT NULL,
    -- NULL: every environment of the project, new ones included.
    environment_id       uuid,
    created_at           timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (org_id, workload_identity_id) REFERENCES workload_identities (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, project_id, environment_id)
        REFERENCES environments (org_id, project_id, id) ON DELETE CASCADE,
    UNIQUE NULLS NOT DISTINCT (org_id, workload_identity_id, project_id, environment_id)
);

ALTER TABLE platform_access ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform_access FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON platform_access
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, DELETE ON platform_access TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON platform_access
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

CREATE TABLE platform_agents (
    id                   uuid        PRIMARY KEY DEFAULT uuidv7(),
    org_id               uuid        NOT NULL REFERENCES orgs (id),
    agent_id             uuid        NOT NULL,
    -- The workload identity it was created under; kept when that identity is deleted.
    workload_identity_id uuid,
    issuer               text        NOT NULL CHECK (btrim(issuer) <> ''),
    subject              text        NOT NULL CHECK (btrim(subject) <> '' AND length(subject) <= 1024),
    -- Display only, as the latest grant carried them (`agent_id`, `workspace`, `nickname`).
    platform_agent_id    text        CHECK (length(platform_agent_id) <= 256),
    platform_workspace   text        CHECK (length(platform_workspace) <= 256),
    nickname             text        CHECK (length(nickname) <= 64),
    created_at           timestamptz NOT NULL DEFAULT now(),
    last_seen_at         timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, workload_identity_id) REFERENCES workload_identities (org_id, id)
        ON DELETE SET NULL (workload_identity_id),
    UNIQUE (org_id, issuer, subject),
    UNIQUE (org_id, agent_id)
);
CREATE INDEX platform_agents_identity_idx ON platform_agents (org_id, workload_identity_id);

ALTER TABLE platform_agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform_agents FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON platform_agents
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());

GRANT SELECT, INSERT ON platform_agents TO locksmith_app;
GRANT UPDATE (platform_agent_id, platform_workspace, nickname, last_seen_at) ON platform_agents TO locksmith_app;

CREATE TRIGGER keep_deleted_row BEFORE DELETE ON platform_agents
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

RESET ROLE;
