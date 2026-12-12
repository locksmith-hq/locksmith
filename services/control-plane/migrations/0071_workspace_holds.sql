-- Workspace holds (owner, 2026-12-12: "pause and resume should be fundamental and across the entire workspace across
-- all projects").
--
-- A hold stops part or all of one workspace (org) until it is lifted. Every reason a workspace stops lives here as one
-- row: an admin pausing agents (`admin.agents`), a paid build's billing suspension or reached quota, a security
-- quarantine. `key` names who owns the hold (`<owner>.<name>`); only that owner places or lifts it. `stops` names what
-- it stops: `changes` (every write in the API, except a short list that keeps the workspace safe and lets it be
-- unblocked), `agents` (every agent, the agent gateway and the MCP gateway) and `relay` (relayed requests only) are
-- checked by the core; any other name is checked by the feature that owns it.
--
-- A hold never stops sign-in, reads, export or unlock: nothing in a workspace is lost or hidden while it is held.
-- Lifting a hold sets `lifted_at`; rows stay, so the table is also the workspace's history of holds.
--
-- `orgs.agents_paused` becomes an `admin.agents` hold and is no longer read.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE workspace_holds (
    id         uuid        PRIMARY KEY DEFAULT uuidv7(),
    org_id     uuid        NOT NULL REFERENCES orgs (id),
    key        text        NOT NULL CHECK (key ~ '^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$' AND length(key) <= 64),
    stops      text[]      NOT NULL CHECK (cardinality(stops) BETWEEN 1 AND 16
                                           AND array_to_string(stops, ',') ~ '^[a-z][a-z0-9_]{0,31}(,[a-z][a-z0-9_]{0,31})*$'),
    reason     text        NOT NULL CHECK (btrim(reason) <> '' AND length(reason) <= 500),
    placed_at  timestamptz NOT NULL DEFAULT now(),
    placed_by  text        NOT NULL CHECK (length(placed_by) <= 100),
    lifted_at  timestamptz,
    lifted_by  text        CHECK (length(lifted_by) <= 100),
    CHECK ((lifted_at IS NULL) = (lifted_by IS NULL))
);
-- At most one live hold per key in a workspace.
CREATE UNIQUE INDEX workspace_holds_live_key ON workspace_holds (org_id, key) WHERE lifted_at IS NULL;
CREATE INDEX workspace_holds_org_idx ON workspace_holds (org_id, placed_at DESC);

ALTER TABLE workspace_holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_holds FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON workspace_holds
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON workspace_holds TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON workspace_holds
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

-- Carry every current agents pause over as an `admin.agents` hold.
ALTER TABLE workspace_holds NO FORCE ROW LEVEL SECURITY;
ALTER TABLE orgs NO FORCE ROW LEVEL SECURITY;
INSERT INTO workspace_holds (org_id, key, stops, reason, placed_by)
SELECT id, 'admin.agents', ARRAY['agents'], 'An admin paused every agent of this workspace.', 'service:control_plane'
  FROM orgs WHERE agents_paused;
ALTER TABLE orgs FORCE ROW LEVEL SECURITY;
ALTER TABLE workspace_holds FORCE ROW LEVEL SECURITY;

RESET ROLE;
