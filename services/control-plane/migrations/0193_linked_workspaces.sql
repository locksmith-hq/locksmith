-- What a build that links the workspaces of one company needs from here (Enterprise; roadmap
-- docs/design/linked-workspaces.md). Workspaces are not linked in this build: the functions below answer "alone", and a
-- private build replaces their bodies in its own migrations, as with `seats_held_elsewhere()` (0078).
--
-- * The feature key `sub_organizations` becomes `linked_workspaces`. Nothing checked the old one.
-- * `org_plans.source` may be `linked`: the plan is another workspace's, copied here.
-- * `seat_pool()`: the workspace whose seats the bound one uses. Two that share seats wait for each other when they
--   add a user.
-- * `seat_already_held(email)`: the user has a seat in that pool already, so adding them here takes no other.
-- * `workspace_deletion_blocked()`: why the bound workspace cannot be deleted now, in words for its owner. Null when it
--   can.
--
-- All three run as the caller, in the transaction bound to the workspace.
SET LOCAL ROLE locksmith_owner;

UPDATE plans SET features = array_replace(features, 'sub_organizations', 'linked_workspaces'), updated_at = now()
 WHERE 'sub_organizations' = ANY (features);

ALTER TABLE org_plans DROP CONSTRAINT org_plans_source_check;
ALTER TABLE org_plans ADD CONSTRAINT org_plans_source_check
    CHECK (source IN ('assigned', 'trial', 'billing', 'linked'));

CREATE FUNCTION seat_pool() RETURNS uuid
    LANGUAGE sql STABLE SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$ SELECT current_org_id() $$;

CREATE FUNCTION seat_already_held(email text) RETURNS boolean
    LANGUAGE sql STABLE SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$ SELECT false $$;

CREATE FUNCTION workspace_deletion_blocked() RETURNS text
    LANGUAGE sql STABLE SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$ SELECT NULL::text $$;

REVOKE ALL ON FUNCTION seat_pool(), seat_already_held(text), workspace_deletion_blocked() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION seat_pool(), seat_already_held(text), workspace_deletion_blocked() TO locksmith_app;

RESET ROLE;
