-- Asking for an MCP server (access requests, part 5): the same request, for the reviewed tools of one server up to a
-- risk, by a user for their own agents or by one agent.
--
-- * A yes writes one rule that carries the request's id. It allows tools up to the risk asked for, for that one agent
--   or that one user's agents, and always has an end. It is read last (`mcp_access`): it opens what no other rule and
--   no default decided, and beats no deny and no `approve`.
-- * An agent names the server, and hears the same whether or not the workspace has one with that name. So the request
--   keeps the name, and `server_id` stays empty when there is none: its user sees which it is.
-- * Who answers: the server's stewards and the workspace's owners and admins, in place of a project's admins.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE access_requests
    ALTER COLUMN project_id DROP NOT NULL,
    ALTER COLUMN environment_id DROP NOT NULL,
    ADD COLUMN server_id uuid,
    -- As it was asked for: the server's name, or what the agent called it.
    ADD COLUMN server_name text CHECK (length(server_name) BETWEEN 1 AND 100),
    ADD COLUMN risk_max text CHECK (risk_max IN ('read', 'write', 'destructive')),
    ADD CONSTRAINT access_requests_one_thing CHECK (
        (server_name IS NULL AND server_id IS NULL AND risk_max IS NULL
            AND project_id IS NOT NULL AND environment_id IS NOT NULL)
        OR (server_name IS NOT NULL AND risk_max IS NOT NULL
            AND project_id IS NULL AND environment_id IS NULL AND NOT can_change)
    ),
    -- Nothing to give without a server.
    ADD CONSTRAINT access_requests_server_there CHECK (
        state <> 'approved' OR server_name IS NULL OR server_id IS NOT NULL
    ),
    ADD CONSTRAINT access_requests_server FOREIGN KEY (org_id, server_id)
        REFERENCES mcp_servers (org_id, id) ON DELETE CASCADE,
    DROP CONSTRAINT access_requests_basis_check,
    ADD CONSTRAINT access_requests_basis_check
        CHECK (basis IN ('own_agent', 'project_admin', 'steward', 'owner'));
CREATE INDEX access_requests_server_idx ON access_requests (org_id, server_id, id DESC) WHERE server_id IS NOT NULL;

ALTER TABLE mcp_access_rules
    ADD COLUMN request_id uuid,
    ADD CONSTRAINT mcp_access_rules_request CHECK (
        request_id IS NULL
        OR (subject_kind IN ('user', 'agent') AND tools = 'risk' AND effect = 'allow'
            AND expires_at IS NOT NULL AND NOT capped AND NOT guardrail)
    );
CREATE UNIQUE INDEX mcp_access_rules_request_idx ON mcp_access_rules (org_id, request_id)
    WHERE request_id IS NOT NULL;

-- As in 0198, and a server's rule counts as the request's access too.
CREATE OR REPLACE FUNCTION end_request_without_grants() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    UPDATE access_requests r SET ended_at = now()
     WHERE r.org_id = OLD.org_id AND r.id = OLD.request_id AND r.state = 'approved' AND r.ended_at IS NULL
       AND r.ends_at > now()
       AND NOT EXISTS (SELECT 1 FROM access_grants g WHERE g.org_id = r.org_id AND g.request_id = r.id)
       AND NOT EXISTS (SELECT 1 FROM agent_grants g WHERE g.org_id = r.org_id AND g.request_id = r.id)
       AND NOT EXISTS (SELECT 1 FROM mcp_access_rules g WHERE g.org_id = r.org_id AND g.request_id = r.id);
    RETURN NULL;
END
$$;
CREATE TRIGGER end_request_without_grants AFTER DELETE ON mcp_access_rules
    FOR EACH ROW WHEN (OLD.request_id IS NOT NULL) EXECUTE FUNCTION end_request_without_grants();

-- As in 0198, and for a server its steward group's members (3) in place of the project's admins.
CREATE OR REPLACE FUNCTION access_request_approvers(request uuid) RETURNS TABLE (user_id uuid, step integer)
    LANGUAGE sql STABLE SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
    SELECT a.who, min(a.step) FROM access_requests r
      CROSS JOIN LATERAL (
          SELECT p.who, 3 AS step FROM project_admins(r.project_id) AS p (who)
          UNION ALL
          SELECT gm.user_id, 3 FROM mcp_servers s
            JOIN group_members gm ON gm.org_id = s.org_id AND gm.group_id = s.steward_group_id
           WHERE s.org_id = r.org_id AND s.id = r.server_id
          UNION ALL
          SELECT m.user_id, 4 FROM memberships m WHERE m.org_id = r.org_id AND m.role IN ('owner', 'admin')
      ) AS a (who, step)
     WHERE r.id = request AND a.who IS DISTINCT FROM r.user_id
     GROUP BY a.who
$$;

RESET ROLE;
