-- Agent data model v2, slice V5 (roadmap docs/design/agent-data-model-v2.md, owner decisions DM-1..DM-6, 2026-12-19):
-- limits on what an agent may do with what it reaches.
--
-- `limits` is a versioned document of ordered rules (`ls_agent_token::limits`): each matches a call by its HTTP
-- method, upstream host and path, and allows it (optionally at most so many calls a second, minute or hour), waits for
-- a person's approval, or denies it. The control plane validates the document in Rust before it is stored and serves
-- it to the gateway, which checks every relayed call against it; the control plane never reads a request. On a grant
-- it limits that grant; on an agent it limits everything the agent reaches, its user's access included. NULL: no
-- limits.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE agent_grants ADD COLUMN limits jsonb
    CHECK (limits IS NULL OR (jsonb_typeof(limits) = 'object' AND limits ->> 'v' = '1'));
ALTER TABLE agents ADD COLUMN limits jsonb
    CHECK (limits IS NULL OR (jsonb_typeof(limits) = 'object' AND limits ->> 'v' = '1'));
GRANT UPDATE (limits) ON agent_grants TO locksmith_app;

RESET ROLE;
