-- Who may decide a held change besides the workspace's owners and admins (roadmap
-- docs/design/secret-change-approvals.md): they are told that it waits (`notify/fanout.rs`).
--
-- Here it is the project's admins, given the role directly or through a group. A build that lets a workspace choose who
-- approves replaces this function in its own migrations, as with `security_orgs()`; its checks must agree with it.
-- Reads under the caller's row-level security: the bound workspace's rows only.
SET LOCAL ROLE locksmith_owner;

CREATE FUNCTION secret_change_deciders(change uuid) RETURNS SETOF uuid
    LANGUAGE sql STABLE SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
    SELECT DISTINCT coalesce(m.user_id, g.user_id)
      FROM secret_changes x
      JOIN project_members m ON m.org_id = x.org_id AND m.project_id = x.project_id
      LEFT JOIN group_members g ON g.org_id = m.org_id AND g.group_id = m.group_id
     WHERE x.id = change AND m.role = 'admin' AND coalesce(m.user_id, g.user_id) IS NOT NULL
$$;
REVOKE ALL ON FUNCTION secret_change_deciders(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION secret_change_deciders(uuid) TO locksmith_app;

RESET ROLE;
