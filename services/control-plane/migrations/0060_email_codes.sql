-- Email sign-in codes and workspace sign-in rules (locksmith-roadmap docs/design/email-codes-and-sign-in-rules.md).
--
-- * `orgs.allow_password|allow_google|allow_github`: which ways of signing in a workspace accepts. A request to the
--   workspace from a sign-in it does not allow is refused. At least one stays on.
-- * `orgs.require_email_code`: every request to the workspace needs a sign-in proven with a code sent by email.
-- * `users.email_code_on`: the user asks for a code on every sign-in, in every workspace.
-- * `email_codes`: the codes sent, one row each. The code itself is kept only as an Argon2id hash. A code belongs
--   to one sign-in (`sign_in`, a SHA-256 of the issuer, subject and the issuer's session marker) and is spent, used
--   up by wrong tries or expired; rows are never deleted.
-- * `proven_sign_ins`: the sign-ins that entered a right code, until they expire or the user signs out.
--
-- Both new tables belong to the user's personal org (the tenant), so a user only ever reads their own rows.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE orgs
    ADD COLUMN allow_password     boolean NOT NULL DEFAULT true,
    ADD COLUMN allow_google       boolean NOT NULL DEFAULT true,
    ADD COLUMN allow_github       boolean NOT NULL DEFAULT true,
    ADD COLUMN require_email_code boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT orgs_some_sign_in CHECK (allow_password OR allow_google OR allow_github);
-- The app role already updates orgs (0002), under the tenant policy.

ALTER TABLE users ADD COLUMN email_code_on boolean NOT NULL DEFAULT false;
GRANT UPDATE (email_code_on) ON users TO locksmith_app;

CREATE TABLE email_codes (
    id         uuid        PRIMARY KEY DEFAULT uuidv7(),
    org_id     uuid        NOT NULL REFERENCES orgs (id),
    user_id    uuid        NOT NULL REFERENCES users (id),
    sign_in    bytea       NOT NULL CHECK (length(sign_in) = 32),
    code_hash  text        NOT NULL CHECK (code_hash LIKE '$argon2id$%'),
    tries      smallint    NOT NULL DEFAULT 0 CHECK (tries >= 0),
    sent_at    timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL CHECK (expires_at > sent_at),
    spent_at   timestamptz
);
CREATE INDEX email_codes_user_idx ON email_codes (org_id, user_id, sent_at DESC);

ALTER TABLE email_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE email_codes FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON email_codes
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT ON email_codes TO locksmith_app;
GRANT UPDATE (tries, spent_at) ON email_codes TO locksmith_app;

CREATE TABLE proven_sign_ins (
    org_id     uuid        NOT NULL REFERENCES orgs (id),
    user_id    uuid        NOT NULL REFERENCES users (id),
    sign_in    bytea       NOT NULL CHECK (length(sign_in) = 32),
    proven_at  timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (user_id, sign_in)
);

ALTER TABLE proven_sign_ins ENABLE ROW LEVEL SECURITY;
ALTER TABLE proven_sign_ins FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON proven_sign_ins
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT ON proven_sign_ins TO locksmith_app;
-- Proving the same sign-in again moves its end; signing out ends it now.
GRANT UPDATE (proven_at, expires_at) ON proven_sign_ins TO locksmith_app;

-- Nothing is deleted for real (0028). The app role has no DELETE on either table; the triggers keep that true if
-- one is ever granted.
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON email_codes
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON proven_sign_ins
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

RESET ROLE;
