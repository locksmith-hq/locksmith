-- Self-host trial 5 (2026-12-11), finding High 2: since beta.6 a production secret is never pinned on first use (GW-2),
-- but pins made before that, or made before the secret's environment was tagged production, stayed and kept sending the
-- production value to whatever host an agent first used. Those pins go: the secret then answers `binding_required`
-- until an owner or admin binds it on the Bindings page. The rows are kept in `deleted_rows` (migration 0028).
-- An upgrade runs this as locksmith_owner, which FORCE RLS shows no rows with no org bound: as in 0071, FORCE is off
-- for the delete and back on after it, in this transaction.
SET LOCAL ROLE locksmith_owner;
ALTER TABLE gateway_binding_defs NO FORCE ROW LEVEL SECURITY;
ALTER TABLE secrets NO FORCE ROW LEVEL SECURITY;
ALTER TABLE environments NO FORCE ROW LEVEL SECURITY;

DELETE FROM gateway_binding_defs b
    USING secrets s, environments e
    WHERE b.source = 'first_use'
      AND s.org_id = b.org_id AND s.id::text = b.spec ->> 'secret_id'
      AND e.org_id = s.org_id AND e.id = s.environment_id
      AND e.production;

ALTER TABLE environments FORCE ROW LEVEL SECURITY;
ALTER TABLE secrets FORCE ROW LEVEL SECURITY;
ALTER TABLE gateway_binding_defs FORCE ROW LEVEL SECURITY;
RESET ROLE;
