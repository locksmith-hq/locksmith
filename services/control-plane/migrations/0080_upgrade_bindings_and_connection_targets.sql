-- Self-host trial 5 (2026-12-11), Medium 4 and 5: two things an upgrade from beta.5 left broken.
--
-- 1. A known service's key in one environment that beta.5 left with no binding. Beta.5 named catalog bindings after
--    the first characters of the secret's id (its timestamp), so of two same-named keys saved in the same moment (dev
--    and prod STRIPE_KEY) one lost the name and got no binding. Since beta.6 a production key is never pinned on first
--    use, so that key now answers `binding_required` even for its real service. The server cannot read a value to
--    detect its service again, so a key with no binding at all takes the catalog binding that every other key of the
--    same name in the same project has, when they all agree on one service. A key whose saved or catalog binding
--    someone deleted stays unbound (the deleted row is in `deleted_rows`). First-use pins do not count here, since
--    0079 removed exactly those for the keys this step binds.
--
-- 2. Connections saved before 0068 have `target_by_admin = false`, so their syncs stopped reaching the install's
--    internal hosts (`egress_denied`). A connection counts as an owner's or admin's when its maker and everyone the
--    ledger shows changing it are owners or admins now.
--
-- An upgrade runs this as locksmith_owner, which FORCE RLS shows no rows with no org bound: as in 0079, FORCE is off
-- for the changes and back on after them, in this transaction.
SET LOCAL ROLE locksmith_owner;
ALTER TABLE gateway_binding_defs NO FORCE ROW LEVEL SECURITY;
ALTER TABLE secrets NO FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp_servers NO FORCE ROW LEVEL SECURITY;
ALTER TABLE integration_connections NO FORCE ROW LEVEL SECURITY;
ALTER TABLE memberships NO FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_events NO FORCE ROW LEVEL SECURITY;
ALTER TABLE deleted_rows NO FORCE ROW LEVEL SECURITY;

-- The binding names end with the random tail of the secret's id, as `gateway_bindings::name_suffixes` makes them.
INSERT INTO gateway_binding_defs (org_id, kind, name, spec, source)
SELECT s.org_id, 'http',
       left(min(b.name), length(min(b.name)) - 7) || '-' || substr(replace(s.id::text, '-', ''), 27, 6),
       jsonb_set(min(b.spec::text)::jsonb, '{secret_id}', to_jsonb(s.id::text)),
       'catalog'
  FROM secrets s
  JOIN secrets sib ON sib.org_id = s.org_id AND sib.project_id = s.project_id AND sib.name = s.name
                  AND sib.id <> s.id
  JOIN gateway_binding_defs b ON b.org_id = s.org_id AND b.kind = 'http' AND b.source = 'catalog'
                             AND b.spec ->> 'secret_id' = sib.id::text
 WHERE s.kind <> 'honey'
   AND NOT EXISTS (SELECT 1 FROM gateway_binding_defs x
                    WHERE x.org_id = s.org_id AND x.spec ->> 'secret_id' = s.id::text)
   AND NOT EXISTS (SELECT 1 FROM mcp_servers m WHERE m.org_id = s.org_id AND m.secret_id = s.id)
   AND NOT EXISTS (SELECT 1 FROM deleted_rows d
                    WHERE d.org_id = s.org_id AND d.table_name = 'gateway_binding_defs'
                      AND d.row -> 'spec' ->> 'secret_id' = s.id::text
                      AND d.row ->> 'source' IS DISTINCT FROM 'first_use')
 GROUP BY s.org_id, s.id
HAVING count(DISTINCT (b.spec - 'secret_id')) = 1
ON CONFLICT DO NOTHING;

UPDATE integration_connections c
   SET target_by_admin = true
 WHERE NOT c.target_by_admin
   AND EXISTS (SELECT 1 FROM memberships m
                WHERE m.org_id = c.org_id AND m.user_id = c.created_by AND m.role IN ('owner', 'admin'))
   AND NOT EXISTS (SELECT 1 FROM audit_events a
                    WHERE a.org_id = c.org_id
                      AND a.kind IN ('integration.connection_created', 'integration.connection_changed')
                      AND a.attrs -> 'connection_id' ->> 'id' = c.id::text
                      AND NOT EXISTS (SELECT 1 FROM memberships m
                                       WHERE m.org_id = a.org_id AND a.actor = 'user:' || m.user_id::text
                                         AND m.role IN ('owner', 'admin')));

ALTER TABLE deleted_rows FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
ALTER TABLE memberships FORCE ROW LEVEL SECURITY;
ALTER TABLE integration_connections FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp_servers FORCE ROW LEVEL SECURITY;
ALTER TABLE secrets FORCE ROW LEVEL SECURITY;
ALTER TABLE gateway_binding_defs FORCE ROW LEVEL SECURITY;
RESET ROLE;
