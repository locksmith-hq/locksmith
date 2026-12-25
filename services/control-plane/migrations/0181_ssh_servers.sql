-- SSH servers agents log in to (roadmap docs/design/ssh-for-agents.md): a binding names the server, its host key, the
-- user and the public half of the key; nothing in it is secret. An approval of kind `ssh` lets an agent log in to one.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE gateway_binding_defs DROP CONSTRAINT gateway_binding_defs_kind_check;
ALTER TABLE gateway_binding_defs ADD CONSTRAINT gateway_binding_defs_kind_check
    CHECK (kind IN ('http', 'git', 'aws', 'gcp', 'ssh'));

ALTER TABLE agent_approvals DROP CONSTRAINT agent_approvals_kind_check;
ALTER TABLE agent_approvals ADD CONSTRAINT agent_approvals_kind_check
    CHECK (kind IN ('http', 'git_push', 'database', 'cloud_credentials', 'ssh'));

RESET ROLE;
