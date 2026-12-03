-- Bindings as org data (change g1-multi-tenant-gateway, owner decision GW-1).
--
-- The shared cloud gateway serves every org and reads each org's bindings from the control plane
-- (`GET /internal/v1/gateway/org-bindings`, service token, org header) instead of a file. One row is one
-- binding: which secret may go to which upstream and how it is injected.
--
-- * `kind`: `http` (relay), `git`, `aws` or `mcp` (an upstream MCP server). Postgres bindings are not
--   served by the shared gateway (its listener is fixed-org only), so there is no `pg` kind yet.
-- * `name`: unique in the org; the console's label and, for `mcp`, the upstream's path segment.
-- * `spec`: the kind's fields exactly as the gateway's bindings document names them (secret ids, origins,
--   header names and templates, rules). Never a secret value: a template holds `{secret}`, not the secret.
--   The API validates it; the gateway validates the whole document again and forces every
--   `allow_private_hosts` off.
--
-- A fixed-org gateway keeps publishing its summaries to `gateway_bindings` (0014); this table is not
-- read for it.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE gateway_binding_defs (
    id         uuid        PRIMARY KEY DEFAULT uuidv7(),
    org_id     uuid        NOT NULL REFERENCES orgs (id),
    kind       text        NOT NULL CHECK (kind IN ('http', 'git', 'aws', 'mcp')),
    name       text        NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    spec       jsonb       NOT NULL CHECK (jsonb_typeof(spec) = 'object'),
    created_by uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, name)
);

-- The gateway allows one binding per secret in each kind, and refuses an org's whole document otherwise.
CREATE UNIQUE INDEX gateway_binding_defs_secret ON gateway_binding_defs (org_id, kind, (spec ->> 'secret_id'));

ALTER TABLE gateway_binding_defs ENABLE ROW LEVEL SECURITY;
ALTER TABLE gateway_binding_defs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON gateway_binding_defs
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());

GRANT SELECT, INSERT, UPDATE, DELETE ON gateway_binding_defs TO locksmith_app;

-- Nothing is deleted for real (0028): a removed binding is kept until the purge.
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON gateway_binding_defs
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

RESET ROLE;
