-- C1 on top of T6: the gateway resolves the signed-in person from `users`, and since 0025 the
-- `users.org_member_read` policy reads `memberships` in its subquery. A policy subquery runs with
-- the caller's privileges, so without this grant every gateway login lookup fails with
-- "permission denied for table memberships" (a 503 on `/v1/oauth/connect`).
--
-- Read-only, and still under `memberships`' own FORCE ROW LEVEL SECURITY policy: the gateway sees
-- only the bound org's rows and the logging-in user's own rows. No write is granted.
SET LOCAL ROLE locksmith_owner;

GRANT SELECT ON memberships TO locksmith_gateway;

RESET ROLE;
