-- One Locksmith agent per platform agent (roadmap docs/design/workload-authorization-grant.md, slice W3).
--
-- A `wag` workload identity in `per_agent` mode (the default) gives every platform agent that signs in through it a
-- Locksmith agent of its own, created on its first grant, named after the grant's `nickname` and given a copy of the
-- access of the identity's agent (its secret grants and project or environment grants). The admin can then block it,
-- see its sessions or narrow its access without touching the others. `shared` keeps W1: every platform agent signs in
-- as the identity's agent.
--
-- `platform_agents` maps a platform agent (the grant's `iss` and `sub`, the draft's agent identifier) to its Locksmith
-- agent, with the ids the grant carried for display. Deleting the agent deletes the mapping (and keeps it in
-- `deleted_rows`); the platform agent then gets a new agent on its next grant.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE workload_identities ADD COLUMN agent_mode text NOT NULL DEFAULT 'per_agent'
    CHECK (agent_mode IN ('shared', 'per_agent'));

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
