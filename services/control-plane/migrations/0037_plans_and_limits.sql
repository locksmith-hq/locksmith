-- Plans and limits (roadmap T12; thread "Build plans and limits", 2026-12-03).
--
-- A plan is what a workspace pays for: Free, Team or Enterprise (decision PL-1). What each plan includes is data,
-- not code, so a price or limit change needs no release: the API reads these rows on every request.
--
-- * `plans`: the catalog. `features` lists the paid features the plan includes, by stable key; `limits` maps a
--   limit key to a whole number, and a key that is absent is unlimited. This migration names the plans and their
--   features (public, like `apps/web/src/console/plans.tsx`) and leaves every limit empty: self-hosted has no
--   limits. Locksmith Cloud fills in its limits from the private repository (decision PL-2).
-- * `org_plans`: the plan of one workspace. No row means Free. A row whose `ends_at` has passed is Free again. When
--   `seats` is set, it is the workspace's user limit (Team and Enterprise are sold per seat).
--
-- The rules the code keeps (AGENTS.md, decision OC-1): a plan never gates unlock, export, read or write. A limit
-- only refuses creating something new; nothing that exists is removed, locked or hidden when a workspace goes over
-- its limit or moves to a smaller plan.
--
-- Limit keys: users, projects, environments_per_project, agents, workload_identities, relayed_requests_per_month,
-- audit_days. Feature keys: see the seed rows below and `apps/api/src/tenant/entitlements.ts`.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE plans (
    id         text        PRIMARY KEY CHECK (id ~ '^[a-z][a-z0-9_]{0,31}$'),
    name       text        NOT NULL CHECK (btrim(name) <> '' AND length(name) <= 64),
    -- Higher includes more; the console sorts and compares plans by it.
    rank       smallint    NOT NULL UNIQUE,
    features   text[]      NOT NULL DEFAULT '{}',
    limits     jsonb       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(limits) = 'object'),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE org_plans (
    org_id     uuid        PRIMARY KEY REFERENCES orgs (id),
    plan_id    text        NOT NULL REFERENCES plans (id),
    seats      integer     CHECK (seats IS NULL OR seats > 0),
    -- Who set it: by hand (an operator), a trial, or billing once it exists.
    source     text        NOT NULL DEFAULT 'assigned' CHECK (source IN ('assigned', 'trial', 'billing')),
    ends_at    timestamptz,
    note       text        NOT NULL DEFAULT '' CHECK (length(note) <= 256),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- The catalog is the same for every workspace: anyone may read it, and the policy is not by org.
ALTER TABLE plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE plans FORCE ROW LEVEL SECURITY;
CREATE POLICY catalog ON plans USING (true) WITH CHECK (true);

ALTER TABLE org_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE org_plans FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON org_plans
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());

-- The app reads the catalog and may change a plan's features and limits (an operator route of the paid build); it
-- cannot add or remove a plan. A workspace's plan is written by that route and, later, by billing.
GRANT SELECT ON plans TO locksmith_app;
GRANT UPDATE (features, limits, updated_at) ON plans TO locksmith_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON org_plans TO locksmith_app;

-- Nothing is deleted for real (0028). `plans` has no org and rows never leave it, so it carries no trigger.
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON org_plans
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

INSERT INTO plans (id, name, rank, features) VALUES
    ('free', 'Free', 0, '{}'),
    ('team', 'Team', 1, ARRAY[
        'groups', 'approvals', 'notification_channels', 'saml_sso', 'secret_rotation',
        'point_in_time_recovery', 'ip_allowlist'
    ]),
    ('enterprise', 'Enterprise', 2, ARRAY[
        'groups', 'approvals', 'notification_channels', 'saml_sso', 'secret_rotation',
        'point_in_time_recovery', 'ip_allowlist',
        'scim', 'custom_roles', 'approval_policies', 'dynamic_secrets', 'audit_streaming', 'own_key',
        'dedicated_database', 'sub_organizations'
    ]);

RESET ROLE;
