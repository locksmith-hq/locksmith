-- Limits answer for Git, databases, cloud credentials and MCP servers too (roadmap docs/design/agent-approvals-part-2.md,
-- A3, approved by the owner 2026-12-23). Version 1 rules speak of HTTP calls only, so an agent with any rule is refused
-- all four. A version 2 document (`ls_agent_token::limits`) names each of them; version 1 keeps its meaning.
--
-- `agent_approvals.kind`: what the person decides about. `http` is one HTTP call, as before; `git_push` the updates of
-- one push; `database` a connection, by database and role; `cloud_credentials` a role, what it may do and for how long.
-- `preview.action` holds what is specific to the kind, which takes more room than a method, a host and a path.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE agent_grants DROP CONSTRAINT agent_grants_limits_check;
ALTER TABLE agent_grants ADD CONSTRAINT agent_grants_limits_check
    CHECK (limits IS NULL OR (jsonb_typeof(limits) = 'object' AND limits ->> 'v' IN ('1', '2')));
ALTER TABLE agents DROP CONSTRAINT agents_limits_check;
ALTER TABLE agents ADD CONSTRAINT agents_limits_check
    CHECK (limits IS NULL OR (jsonb_typeof(limits) = 'object' AND limits ->> 'v' IN ('1', '2')));

ALTER TABLE agent_approvals ADD COLUMN kind text NOT NULL DEFAULT 'http'
    CHECK (kind IN ('http', 'git_push', 'database', 'cloud_credentials'));
ALTER TABLE agent_approvals DROP CONSTRAINT agent_approvals_preview_check;
ALTER TABLE agent_approvals ADD CONSTRAINT agent_approvals_preview_check
    CHECK (jsonb_typeof(preview) = 'object' AND length(preview::text) <= 16000);

RESET ROLE;
