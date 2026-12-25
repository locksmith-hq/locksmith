-- Service accounts (locksmith-roadmap docs/design/ci-and-terminal-secrets.md, slice R1): the identity of a CI job, a
-- server or Terraform. Not a user (no seat, no email, and it stays when its creator leaves) and not an agent: no agent
-- grant can name one, and no route that serves agents accepts one.
--
-- This table is the account only. How it signs in and what it may do are tables of their own, and an account without
-- them can do nothing. `paused_at` stops every sign-in and call of the account without taking its access away.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE service_accounts (
    id           uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id    text        NOT NULL DEFAULT new_public_id('svc') CHECK (public_id ~ '^svc_[A-Za-z0-9]{14}$'),
    org_id       uuid        NOT NULL REFERENCES orgs (id),
    name         text        NOT NULL CHECK (btrim(name) <> '' AND length(name) <= 200),
    created_by   uuid        REFERENCES users (id),
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    paused_at    timestamptz,
    UNIQUE (org_id, id),
    UNIQUE (org_id, name)
);
CREATE UNIQUE INDEX service_accounts_public_id_key ON service_accounts (public_id);

ALTER TABLE service_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE service_accounts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON service_accounts
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());

GRANT SELECT, INSERT, DELETE ON service_accounts TO locksmith_app;
GRANT UPDATE (name, last_used_at, paused_at) ON service_accounts TO locksmith_app;

CREATE TRIGGER register_public_id AFTER INSERT ON service_accounts
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

-- Nothing is deleted for real (0028).
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON service_accounts
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

RESET ROLE;
