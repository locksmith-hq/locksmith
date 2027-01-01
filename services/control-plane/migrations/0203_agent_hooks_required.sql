-- Agent hooks that users may not turn off (owner decision 2027-01-01).
--
-- The desktop app puts Locksmith's hook and MCP server in the settings of the agents on a computer only when its user
-- says so. An owner or admin can decide it for the workspace: then it is on for every member and stays on.
ALTER TABLE orgs ADD COLUMN agent_hooks_required boolean NOT NULL DEFAULT false;
