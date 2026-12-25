-- Who approves an agent's held call besides the workspace's owners and admins, when a workspace chose it for an
-- environment (roadmap docs/admin/features/team/routed-approvals.md).
--
-- * `agent_calls_routed(environment)`: somebody was chosen for the calls that use its secrets, so the agent's own user no
--   longer approves them. It stays true when everybody chosen has left: nobody gets by that what they were not given.
-- * `agent_call_approvers(environment)`: the users chosen, each once.
--
-- Here nobody can be chosen. A build that lets a workspace choose replaces both functions in its own migrations, as with
-- `secret_change_deciders()` (0147). The API's checks (`api/agent_approvals.rs`) and who is told (`notify/fanout.rs`)
-- read nothing else. Both read under the caller's row-level security: the bound workspace's rows only.
SET LOCAL ROLE locksmith_owner;

CREATE FUNCTION agent_calls_routed(environment uuid) RETURNS boolean
    LANGUAGE sql STABLE SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$ SELECT false $$;

CREATE FUNCTION agent_call_approvers(environment uuid) RETURNS SETOF uuid
    LANGUAGE sql STABLE SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$ SELECT NULL::uuid WHERE false $$;

REVOKE ALL ON FUNCTION agent_calls_routed(uuid), agent_call_approvers(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agent_calls_routed(uuid), agent_call_approvers(uuid) TO locksmith_app;

RESET ROLE;
