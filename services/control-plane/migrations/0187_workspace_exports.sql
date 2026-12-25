-- Exporting a workspace's values (locksmith-roadmap docs/design/no-secrets-on-the-computer.md, "Exporting from a
-- workspace").
--
-- A row is one ask to export every value, made by `smith export --workspace` with a public key whose private half stays
-- in its memory. It gives nothing until the same user approves it in the console with a fresh code, and then for a few
-- minutes only. The gateway seals the values to `public_key` and to no other key. No value is ever in this table.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE workspace_exports (
    id          uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id   text        NOT NULL DEFAULT new_public_id('wex') CHECK (public_id ~ '^wex_[A-Za-z0-9]{14}$'),
    org_id      uuid        NOT NULL REFERENCES orgs (id),
    user_id     uuid        NOT NULL REFERENCES users (id),
    public_key  bytea       NOT NULL CHECK (octet_length(public_key) = 1216),
    -- What the terminal and the console both show, so the user sees that they approve their own command.
    code        text        NOT NULL CHECK (code ~ '^[A-Z2-9]{4}-[A-Z2-9]{4}$'),
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    approved_at timestamptz,
    denied_at   timestamptz,
    CHECK (approved_at IS NULL OR denied_at IS NULL)
);
CREATE UNIQUE INDEX workspace_exports_public_id_key ON workspace_exports (public_id);
CREATE INDEX workspace_exports_user ON workspace_exports (org_id, user_id, created_at);

ALTER TABLE workspace_exports ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_exports FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON workspace_exports
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());

GRANT SELECT, INSERT ON workspace_exports TO locksmith_app;
GRANT UPDATE (expires_at, approved_at, denied_at) ON workspace_exports TO locksmith_app;

CREATE TRIGGER register_public_id AFTER INSERT ON workspace_exports
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

-- Nothing is deleted for real (0028).
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON workspace_exports
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

RESET ROLE;
