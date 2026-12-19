-- Plan limits per workspace and invite abuse control (launch gap C-6, owner 2026-12-19).
--
-- * `org_plans.limits`: a workspace's own limits over its plan's (an Enterprise contract's quota, set per contract).
--   A key left out keeps the plan's limit, a number replaces it and `null` makes it unlimited. Seats, when set, stay
--   the user limit, never more than the plan's own user limit (Team is sold per seat up to its limit).
-- * `invites_org_created_idx`: the daily cap on invites a workspace makes counts its recent rows.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE org_plans
    ADD COLUMN limits jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(limits) = 'object');

CREATE INDEX invites_org_created_idx ON invites (org_id, created_at);

RESET ROLE;
