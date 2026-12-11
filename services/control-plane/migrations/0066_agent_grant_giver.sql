-- Who gave a key grant to an agent (security review 2026-12-11, M1). A non-manager may give a service agent keys of an
-- environment that is not production; when that environment is later tagged production, or protect_production is
-- switched on, such grants are revoked (`policy::revoke_unmanaged_production_grants`). Scope grants already record
-- `created_by` (0055); key grants did not.
--
-- Existing grants take their giver from the ledger's `grant.created` event (a person as `user:<uuid>`). A grant whose
-- event names no person (the policy service, the dev header) keeps NULL: it is never revoked for this reason.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE agent_grants ADD COLUMN created_by uuid REFERENCES users (id);

-- The migration role has no tenant bound, so lift FORCE for the backfill and restore it in the same transaction, as
-- 0023, 0031 and 0046 do.
ALTER TABLE agent_grants NO FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_events NO FORCE ROW LEVEL SECURITY;
ALTER TABLE users NO FORCE ROW LEVEL SECURITY;
UPDATE agent_grants g
   SET created_by = u.id
  FROM audit_events a
  JOIN users u ON a.actor = 'user:' || u.id::text
 WHERE a.org_id = g.org_id AND a.kind = 'grant.created' AND a.target = 'grant:' || g.id::text;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_grants FORCE ROW LEVEL SECURITY;

-- A manager giving a key the agent already holds takes the grant over (`grant_batch::give_agent_key`).
GRANT UPDATE (created_by) ON agent_grants TO locksmith_app;
