-- Access that belongs to a request, and to one agent (access requests, part 1).
--
-- An access request ends in the grants there are already, so nothing new decides who may use what. Two things were
-- missing for that:
--
-- * `request_id` (`access_grants`, `agent_grants`): the request a grant came from. It is part of the unique key, so
--   access for an hour never replaces the lasting grant on the same key, and is gone by itself when it ends. Such a
--   grant always has an end. The requests themselves come with the next migration of this change.
-- * `access_grants.agent_id`: one agent of the user the grant names. The user's other agents, and the user, get
--   nothing from it. It is how an agent gets a key that its user does not have: someone who may give it said yes to
--   that agent. Never a write: agents use keys, they do not change them.
--
-- An agent that its own user says yes to needs no more than an `agent_grants` row, as today: that one never reaches
-- more than the user does.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE access_grants
    ADD COLUMN request_id uuid,
    ADD COLUMN agent_id   uuid,
    ADD FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id) ON DELETE CASCADE,
    ADD CONSTRAINT access_grants_request_ends CHECK (request_id IS NULL OR expires_at IS NOT NULL),
    ADD CONSTRAINT access_grants_agent_of_a_request
        CHECK (agent_id IS NULL OR (user_id IS NOT NULL AND request_id IS NOT NULL AND NOT can_write));
ALTER TABLE access_grants DROP CONSTRAINT access_grants_target_key;
ALTER TABLE access_grants
    ADD CONSTRAINT access_grants_target_key
        UNIQUE NULLS NOT DISTINCT
        (org_id, project_id, environment_id, secret_id, user_id, group_id, agent_id, request_id);
CREATE INDEX access_grants_agent_idx ON access_grants (org_id, agent_id) WHERE agent_id IS NOT NULL;
CREATE INDEX access_grants_request_idx ON access_grants (org_id, request_id) WHERE request_id IS NOT NULL;

ALTER TABLE agent_grants
    ADD COLUMN request_id uuid,
    ADD CONSTRAINT agent_grants_request_ends CHECK (request_id IS NULL OR expires_at IS NOT NULL);
ALTER TABLE agent_grants DROP CONSTRAINT agent_grants_target_key;
ALTER TABLE agent_grants
    ADD CONSTRAINT agent_grants_target_key
        UNIQUE NULLS NOT DISTINCT (org_id, agent_id, project_id, environment_id, secret_id, mode, request_id);
CREATE INDEX agent_grants_request_idx ON agent_grants (org_id, request_id) WHERE request_id IS NOT NULL;

RESET ROLE;
