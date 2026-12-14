-- Removing a member deletes the agents they connected in that workspace (owner decision 2026-12-14). Until then a
-- removed member's agents stayed, hidden from lists and refused by the gateway (PR 1083), and came back if the person
-- was added again. This deletes those left-over agents once, as the API now does on every removal: a person's agent
-- (connected_by on its profile, or else whoever approved its first OAuth code) whose person has no membership in the
-- agent's workspace. Service agents (no person) stay. Sessions, grants, profiles and the rest go by ON DELETE CASCADE,
-- and every row is kept in `deleted_rows` (migration 0028). The API writes an `agent.deleted` event for each agent it
-- deletes from now on, and these older ones have the member's `member.removed` / `member.left` event.
-- An upgrade runs this as locksmith_owner, which FORCE RLS shows no rows with no org bound: as in 0079, FORCE is off
-- for the delete and back on after it, in this transaction.
SET LOCAL ROLE locksmith_owner;
ALTER TABLE agents NO FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_profiles NO FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_oauth_codes NO FORCE ROW LEVEL SECURITY;
ALTER TABLE memberships NO FORCE ROW LEVEL SECURITY;

DELETE FROM agents a
    WHERE EXISTS (
        SELECT 1 FROM (SELECT coalesce(
            (SELECT p.connected_by FROM agent_profiles p WHERE p.org_id = a.org_id AND p.agent_id = a.id),
            (SELECT o.created_by FROM agent_oauth_codes o WHERE o.agent_id = a.id ORDER BY o.created_at LIMIT 1)
        ) AS person) w
        WHERE w.person IS NOT NULL
          AND NOT EXISTS (SELECT 1 FROM memberships m WHERE m.org_id = a.org_id AND m.user_id = w.person));

ALTER TABLE memberships FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_oauth_codes FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_profiles FORCE ROW LEVEL SECURITY;
ALTER TABLE agents FORCE ROW LEVEL SECURITY;
RESET ROLE;
