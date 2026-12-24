-- What agents may do without asking with the secrets of an environment (roadmap docs/design/agent-approvals-part-2.md,
-- A2, approved by the owner 2026-12-23). One more limits document beside the agent's own and its grants': the gateway
-- takes the strictest. Whoever manages the environment sets it, so it counts as set by an admin.
--
-- `agent_limits_identities`: whether it holds for agent identities too. A new project's production environments start
-- with "ask before changes" for users' agents only: nobody may be watching an agent identity, whose work would stop.
-- Environments that exist keep having none.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE environments ADD COLUMN agent_limits jsonb
    CHECK (agent_limits IS NULL OR (jsonb_typeof(agent_limits) = 'object' AND agent_limits ->> 'v' = '2'));
ALTER TABLE environments ADD COLUMN agent_limits_identities boolean NOT NULL DEFAULT true;

RESET ROLE;
