-- Agent data model v2, slice V1 (roadmap docs/design/agent-data-model-v2.md, owner decisions DM-1..DM-6, 2026-12-19).
--
-- `agents` says itself what kind of agent it is and whose it is, instead of each reader working it out from
-- `agent_profiles.connected_by`, the first OAuth code's `created_by` and `platform_agents`:
--
-- * `kind`: `user` (a user's agent, connected from the console; acts for `owner_user_id`), `service` (belongs to the
--   workspace: registered with an enrollment secret or mapped from a CI or cluster workload), `platform` (one agent of a
--   trusted agent platform, created on its first workload authorization grant, 0064).
-- * `owner_user_id`: the user a `user` agent acts for, set exactly for that kind. It decides access, so it lives here
--   and not on the profile, which only records what was observed.
-- * `expires_at`: the agent's absolute end. NULL: none. At or after it no token is minted for the agent and nothing
--   renews it; only a new agent helps. The other two lifetime clocks (idle and sign-in length) move to the agent's
--   credentials in slice V2.
-- * `last_used_at`: the last gateway heartbeat for the agent, written at most once a minute.
-- * `max_token_seconds`: an optional cap below the 15-minute agent token lifetime.
--
-- Until slice V7 removes the old sources, a trigger keeps `owner_user_id` in step when a profile records the person
-- who connected the agent, so every writer of `agent_profiles.connected_by` (this build or a paid one) stays correct.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE agents
    ADD COLUMN kind              text        NOT NULL DEFAULT 'service' CHECK (kind IN ('user', 'service', 'platform')),
    ADD COLUMN owner_user_id     uuid        REFERENCES users (id),
    ADD COLUMN expires_at        timestamptz,
    ADD COLUMN last_used_at      timestamptz,
    ADD COLUMN max_token_seconds integer     CHECK (max_token_seconds BETWEEN 60 AND 900);

-- Existing rows, as every reader worked it out until now. An upgrade runs this as locksmith_owner, which FORCE RLS shows
-- no rows with no org bound: as in 0079, FORCE is off for these writes and back on after them, in this transaction.
ALTER TABLE agents NO FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_profiles NO FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_oauth_codes NO FORCE ROW LEVEL SECURITY;
ALTER TABLE platform_agents NO FORCE ROW LEVEL SECURITY;

UPDATE agents a SET kind = 'platform'
    WHERE EXISTS (SELECT 1 FROM platform_agents pa WHERE pa.org_id = a.org_id AND pa.agent_id = a.id);
UPDATE agents a SET kind = 'user', owner_user_id = w.person
    FROM (SELECT x.id, coalesce(
            (SELECT p.connected_by FROM agent_profiles p WHERE p.org_id = x.org_id AND p.agent_id = x.id),
            (SELECT o.created_by FROM agent_oauth_codes o WHERE o.agent_id = x.id ORDER BY o.created_at LIMIT 1)
          ) AS person
          FROM agents x) w
    WHERE w.id = a.id AND w.person IS NOT NULL AND a.kind = 'service';
UPDATE agents a SET last_used_at = p.last_seen_at
    FROM agent_profiles p WHERE p.org_id = a.org_id AND p.agent_id = a.id AND p.last_seen_at IS NOT NULL;

ALTER TABLE platform_agents FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_oauth_codes FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_profiles FORCE ROW LEVEL SECURITY;
ALTER TABLE agents FORCE ROW LEVEL SECURITY;

-- A user's agent has its user, and only a user's agent has one.
ALTER TABLE agents ADD CONSTRAINT agents_owner_matches_kind CHECK ((kind = 'user') = (owner_user_id IS NOT NULL));

-- A person's agents, for removing a member, blocking a person's agents and the member filters.
CREATE INDEX agents_owner_idx ON agents (org_id, owner_user_id) WHERE owner_user_id IS NOT NULL;
-- The absolute end, for the sweep and the agent-access read.
CREATE INDEX agents_expires_idx ON agents (org_id, expires_at) WHERE expires_at IS NOT NULL;

-- Transitional, until slice V7: a profile that records who connected the agent makes it that person's agent.
CREATE FUNCTION agent_owner_from_profile() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    IF NEW.connected_by IS NOT NULL THEN
        UPDATE agents SET kind = 'user', owner_user_id = NEW.connected_by
            WHERE org_id = NEW.org_id AND id = NEW.agent_id AND kind <> 'platform'
              AND owner_user_id IS DISTINCT FROM NEW.connected_by;
    END IF;
    RETURN NULL;
END
$$;
CREATE TRIGGER agent_owner_from_profile AFTER INSERT OR UPDATE OF connected_by ON agent_profiles
    FOR EACH ROW EXECUTE FUNCTION agent_owner_from_profile();

RESET ROLE;
