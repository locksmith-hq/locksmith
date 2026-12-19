-- Agent data model v2, slice V4 (roadmap docs/design/agent-data-model-v2.md, owner decisions DM-1..DM-6, 2026-12-19):
-- one grants table for agents, and a user's agent computed live from its user (DM-3).
--
-- 1. `agent_grants` takes a target the way `access_grants` does: a key (project, environment and secret), an
--    environment (project and environment) or a whole project (project only), environments and secrets added later
--    included. The rows of `agent_scope_grants` (0055) move in, keeping their ids and their `sgr_` public ids, so an
--    id given out before still names the grant. `includes_restricted` and `reason` come with them. A grant on more
--    than one key is relay only; a delegate grant names its key.
-- 2. A user's agent holds no copies of its user's access any more: the API reads what its user may use now when the
--    gateway asks. The copies the grant sync made for agents that follow their user are removed (kept in
--    `deleted_rows`, 0028). An agent narrowed to some keys keeps exactly those, and they still only reach what its
--    user may use.
--
-- Until slice V7 drops `agent_scope_grants`, a trigger carries a write to it (a build from before this slice during
-- the rollout) over to `agent_grants`.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE agent_grants
    ADD COLUMN project_id          uuid,
    ADD COLUMN environment_id      uuid,
    ADD COLUMN includes_restricted boolean NOT NULL DEFAULT false,
    ADD COLUMN reason              text    NOT NULL DEFAULT '' CHECK (length(reason) <= 256),
    ALTER COLUMN secret_id DROP NOT NULL;
ALTER TABLE agent_grants DROP CONSTRAINT agent_grants_public_id_check;
ALTER TABLE agent_grants ADD CONSTRAINT agent_grants_public_id_check
    CHECK (public_id ~ '^(grt|sgr)_[A-Za-z0-9]{14}$');

ALTER TABLE agent_grants NO FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_scope_grants NO FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_profiles NO FORCE ROW LEVEL SECURITY;
ALTER TABLE agents NO FORCE ROW LEVEL SECURITY;
ALTER TABLE secrets NO FORCE ROW LEVEL SECURITY;
UPDATE agent_grants g SET project_id = s.project_id, environment_id = s.environment_id
  FROM secrets s WHERE s.org_id = g.org_id AND s.id = g.secret_id;
INSERT INTO agent_grants (id, public_id, org_id, agent_id, project_id, environment_id, secret_id, mode,
                          includes_restricted, expires_at, reason, created_by, created_at)
SELECT id, public_id, org_id, agent_id, project_id, environment_id, NULL, 'relay',
       includes_restricted, expires_at, reason, created_by, created_at
  FROM agent_scope_grants;
-- The copies: relay keys of a user's agent that follows its user, as the sync gave them (no giver, no end). A key a
-- person gave it on purpose, or with an end, stays: once it ends it keeps that key away from the agent, as before.
DELETE FROM agent_grants g
 USING agents a
 WHERE a.id = g.agent_id AND a.owner_user_id IS NOT NULL AND g.secret_id IS NOT NULL AND g.mode = 'relay'
   AND g.created_by IS NULL AND g.expires_at IS NULL
   AND coalesce((SELECT p.follows_person FROM agent_profiles p WHERE p.agent_id = a.id), true);
ALTER TABLE secrets FORCE ROW LEVEL SECURITY;
ALTER TABLE agents FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_profiles FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_scope_grants FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_grants FORCE ROW LEVEL SECURITY;

ALTER TABLE agent_grants
    ALTER COLUMN project_id SET NOT NULL,
    ADD CONSTRAINT agent_grants_key_has_environment CHECK (secret_id IS NULL OR environment_id IS NOT NULL),
    ADD CONSTRAINT agent_grants_delegate_names_a_key CHECK (mode = 'relay' OR secret_id IS NOT NULL),
    ADD FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id) ON DELETE CASCADE,
    ADD FOREIGN KEY (org_id, project_id, environment_id) REFERENCES environments (org_id, project_id, id)
        ON DELETE CASCADE,
    ADD CONSTRAINT agent_grants_target_key
        UNIQUE NULLS NOT DISTINCT (org_id, agent_id, project_id, environment_id, secret_id, mode);
CREATE INDEX agent_grants_project_idx ON agent_grants (org_id, project_id);
-- `agent_grants_org_id_agent_id_secret_id_mode_key` stays until slice V7: a build from before this slice names it in
-- `ON CONFLICT (org_id, agent_id, secret_id, mode)` while the rollout runs. It treats NULL as distinct, so the
-- environment and project grants (no key) never clash on it.

-- Giving a whole environment or project again replaces its end, reason and giver.
GRANT UPDATE (expires_at, reason, includes_restricted, created_at) ON agent_grants TO locksmith_app;

-- A writer that names only the key (a build from before this slice, a paid build) gets its project and environment.
CREATE FUNCTION agent_grants_fill_target() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.secret_id IS NOT NULL AND NEW.project_id IS NULL THEN
        SELECT s.project_id, s.environment_id INTO NEW.project_id, NEW.environment_id
          FROM secrets s WHERE s.org_id = NEW.org_id AND s.id = NEW.secret_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'agent grant names a secret that does not exist' USING ERRCODE = 'foreign_key_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER agent_grants_fill_target BEFORE INSERT ON agent_grants
    FOR EACH ROW EXECUTE FUNCTION agent_grants_fill_target();

-- A write to `agent_scope_grants` lands in `agent_grants` too (until V7 drops the table).
CREATE FUNCTION agent_scope_grants_to_agent_grants() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        DELETE FROM agent_grants WHERE id = OLD.id;
        RETURN OLD;
    END IF;
    INSERT INTO agent_grants (id, public_id, org_id, agent_id, project_id, environment_id, secret_id, mode,
                              includes_restricted, expires_at, reason, created_by, created_at)
    VALUES (NEW.id, NEW.public_id, NEW.org_id, NEW.agent_id, NEW.project_id, NEW.environment_id, NULL, 'relay',
            NEW.includes_restricted, NEW.expires_at, NEW.reason, NEW.created_by, NEW.created_at)
    ON CONFLICT (id) DO UPDATE SET includes_restricted = EXCLUDED.includes_restricted,
        expires_at = EXCLUDED.expires_at, reason = EXCLUDED.reason, created_by = EXCLUDED.created_by,
        created_at = EXCLUDED.created_at;
    RETURN NEW;
END
$$;
CREATE TRIGGER agent_scope_grants_to_agent_grants AFTER INSERT OR UPDATE OR DELETE ON agent_scope_grants
    FOR EACH ROW EXECUTE FUNCTION agent_scope_grants_to_agent_grants();

RESET ROLE;
