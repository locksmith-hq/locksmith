-- Changes by authorized hub apps that wait for a person (change m3-hub-approvals).
--
-- A workspace may have changes in production, and changes in chosen areas, wait for a person: the call is refused at
-- once (an MCP client gives up long before a person answers) and an approval is opened here. The user who authorized
-- the app, or an owner or admin, approves or denies it in the console. Approving lets that exact call through once
-- (matched by `args_sha256`, used up: `spent_at`) within an hour; the app calls again. Public id `hap_`.
--
-- The settings live on the workspace's `hub_access_limits` row: `approve_production` and `approve_areas` (area names).
-- The open build reads them and holds calls; turning them on and deciding is the paid `mcp_change_approvals` feature
-- (Enterprise). `preview` holds the arguments' names and short values with anything that looks like a credential
-- masked, never a secret's value.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE hub_access_limits
    ADD COLUMN approve_production boolean NOT NULL DEFAULT false,
    ADD COLUMN approve_areas      jsonb   NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(approve_areas) = 'array');

CREATE TABLE hub_call_approvals (
    id            uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id     text        NOT NULL DEFAULT new_public_id('hap') CHECK (public_id ~ '^hap_[A-Za-z0-9]{14}$'),
    org_id        uuid        NOT NULL REFERENCES orgs (id),
    connection_id uuid        NOT NULL REFERENCES hub_connections (id),
    user_id       uuid        NOT NULL REFERENCES users (id),
    tool          text        NOT NULL CHECK (tool ~ '^[a-z0-9_]{1,64}$'),
    area          text        NOT NULL CHECK (area ~ '^[a-z_]{1,32}$'),
    production    boolean     NOT NULL,
    args_sha256   text        NOT NULL CHECK (args_sha256 ~ '^[0-9a-f]{64}$'),
    preview       jsonb       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(preview) = 'object'
                                                           AND length(preview::text) <= 4000),
    state         text        NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'approved', 'denied', 'expired')),
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL DEFAULT now() + interval '24 hours',
    decided_by    uuid        REFERENCES users (id),
    decided_at    timestamptz,
    spent_at      timestamptz,
    CHECK ((state IN ('approved', 'denied')) = (decided_at IS NOT NULL)),
    CHECK (spent_at IS NULL OR state = 'approved')
);
CREATE UNIQUE INDEX hub_call_approvals_public_id_key ON hub_call_approvals (public_id);
CREATE INDEX hub_call_approvals_connection ON hub_call_approvals (connection_id, args_sha256, created_at DESC);
CREATE INDEX hub_call_approvals_open ON hub_call_approvals (org_id, created_at DESC) WHERE state = 'open';

ALTER TABLE hub_call_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE hub_call_approvals FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON hub_call_approvals
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON hub_call_approvals TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON hub_call_approvals
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER register_public_id AFTER INSERT ON hub_call_approvals
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

UPDATE plans SET features = array_append(features, 'mcp_change_approvals'), updated_at = now()
 WHERE id = 'enterprise' AND NOT ('mcp_change_approvals' = ANY (features));

RESET ROLE;
