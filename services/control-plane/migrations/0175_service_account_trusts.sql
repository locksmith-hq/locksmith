-- How a service account signs in without a stored credential (locksmith-roadmap docs/design/ci-and-terminal-secrets.md,
-- "What a trust must pin").
--
-- A trust says which identity token of a CI platform may become this account: `spec` is what the API was given, and the
-- API works out the exact claims to check from it at every sign-in. Nothing here is a secret.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE service_account_trusts (
    id                 uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id          text        NOT NULL DEFAULT new_public_id('sat') CHECK (public_id ~ '^sat_[A-Za-z0-9]{14}$'),
    org_id             uuid        NOT NULL REFERENCES orgs (id),
    service_account_id uuid        NOT NULL,
    issuer             text        NOT NULL CHECK (issuer <> ''),
    spec               jsonb       NOT NULL CHECK (jsonb_typeof(spec) = 'object'),
    created_by         uuid        REFERENCES users (id),
    created_at         timestamptz NOT NULL DEFAULT now(),
    last_used_at       timestamptz,
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, service_account_id) REFERENCES service_accounts (org_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX service_account_trusts_public_id_key ON service_account_trusts (public_id);
CREATE INDEX service_account_trusts_account ON service_account_trusts (org_id, service_account_id);

ALTER TABLE service_account_trusts ENABLE ROW LEVEL SECURITY;
ALTER TABLE service_account_trusts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON service_account_trusts
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());

GRANT SELECT, INSERT, DELETE ON service_account_trusts TO locksmith_app;
GRANT UPDATE (last_used_at) ON service_account_trusts TO locksmith_app;

CREATE TRIGGER register_public_id AFTER INSERT ON service_account_trusts
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

-- Nothing is deleted for real (0028).
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON service_account_trusts
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

-- The identity tokens already used, so that each one gives a token that can read values once only, on every instance of
-- the API. `digest` is a SHA-256 of the issuer and the token's `jti`, never the token. A row is of no use once the
-- identity token has ended, so the next sign-in removes it; it is a memory, not product data, and is not kept.
CREATE TABLE identity_token_uses (
    org_id     uuid        NOT NULL REFERENCES orgs (id),
    digest     bytea       NOT NULL CHECK (octet_length(digest) = 32),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, digest)
);
CREATE INDEX identity_token_uses_ended ON identity_token_uses (org_id, expires_at);

ALTER TABLE identity_token_uses ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity_token_uses FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON identity_token_uses
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());

GRANT SELECT, INSERT, DELETE ON identity_token_uses TO locksmith_app;

RESET ROLE;
