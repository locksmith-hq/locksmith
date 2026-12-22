-- Deleting an agent deletes its sessions, and each deleted session looks for the sessions that name it as their parent.
-- With no index on those columns every one of these lookups reads the whole table, so deleting an agent took longer
-- with each session the workspace ever had.
SET LOCAL ROLE locksmith_owner;

CREATE INDEX agent_sessions_agent_idx ON agent_sessions (org_id, agent_id);
CREATE INDEX agent_sessions_parent_idx ON agent_sessions (org_id, parent_session_id)
    WHERE parent_session_id IS NOT NULL;
CREATE INDEX agent_sessions_originator_idx ON agent_sessions (org_id, originator_agent_id)
    WHERE originator_agent_id IS NOT NULL;

RESET ROLE;
