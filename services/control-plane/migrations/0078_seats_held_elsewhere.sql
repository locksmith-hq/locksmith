-- Seats a paid build holds outside memberships and open invites, such as people a company's directory added who have
-- not signed in yet (SCIM pending members, design sso-scim-audit-streaming SC-6). The user limit counts them like
-- open invites. The open build holds none; a paid build's own migration replaces this function's body. It runs as
-- the caller, inside the transaction bound to the workspace, so row-level security limits it to that workspace.
-- Owned by the owner role, like every object, so a paid build's migration (run as that role) can replace it.
SET LOCAL ROLE locksmith_owner;
CREATE OR REPLACE FUNCTION seats_held_elsewhere() RETURNS bigint
LANGUAGE sql STABLE AS $$ SELECT 0::bigint $$;
-- Replacing the body (CREATE OR REPLACE) keeps this grant.
GRANT EXECUTE ON FUNCTION seats_held_elsewhere() TO locksmith_app;
RESET ROLE;
