-- One person, many ways to sign in (design apps/docs/content/sign-in/account-linking.md). A user is the person; an identity
-- is one `(issuer, subject)` an issuer vouched for (a Cognito user per provider, or one Keycloak user that brokers
-- several). Before this, every identity was a `users` row of its own, and email linking gave the second one a row
-- that only shared the first one's personal workspace. Now a new identity whose verified email matches a user that
-- links by email is attached to that user, so invites, memberships, settings and the email code follow the person.
--
-- * `users.issuer, users.subject` stay as the user's first identity, so no reference to a user changes.
-- * `user_identities` holds every identity of a user, the first one included: the `users_first_identity` trigger adds
--   it when a user row is inserted, and the backfill below adds it for every existing user. Users that email linking
--   already split in two stay two users (merging them is a separate change).
-- * `provider` is how the identity last signed in (`password`, `google`, `github`, or a connection's name), lower
--   case; NULL until it next signs in, for the backfilled rows. One Keycloak user may sign in through several.
--
-- RLS: tenanted by the user's personal workspace (`org_id`), and visible to its own identity in a sign-in
-- transaction (`app.login_issuer`, `app.login_subject`), as `users` is. An identity is only ever written by itself,
-- in the workspace of the user it belongs to. The `users` policy also lets any identity of a user read and update
-- that user, so a request made with a linked identity reaches the person's row.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE user_identities (
    id             uuid        PRIMARY KEY DEFAULT uuidv7(),
    user_id        uuid        NOT NULL REFERENCES users (id),
    org_id         uuid        NOT NULL REFERENCES orgs (id),
    issuer         text        NOT NULL CHECK (btrim(issuer) <> ''),
    subject        text        NOT NULL CHECK (btrim(subject) <> ''),
    provider       text        CHECK (provider IS NULL OR (provider = lower(provider) AND btrim(provider) <> '')),
    email          text        CHECK (email IS NULL OR btrim(email) <> ''),
    email_verified boolean     NOT NULL DEFAULT false,
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (issuer, subject)
);
CREATE INDEX user_identities_user_idx ON user_identities (user_id, created_at);

-- Every existing user's first identity. `users` is FORCE'd and the migration role has no tenant bound: lift FORCE for
-- this statement and restore it in the same transaction, as 0023 does.
ALTER TABLE users NO FORCE ROW LEVEL SECURITY;
INSERT INTO user_identities (user_id, org_id, issuer, subject, email, email_verified, created_at)
    SELECT id, personal_org_id, issuer, subject, email, email_verified, created_at FROM users;
ALTER TABLE users FORCE ROW LEVEL SECURITY;

ALTER TABLE user_identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_identities FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_identities
    USING (
        org_id = current_org_id()
        OR (issuer = NULLIF(current_setting('app.login_issuer', true), '')
            AND subject = NULLIF(current_setting('app.login_subject', true), ''))
    )
    WITH CHECK (
        org_id = current_org_id()
        AND issuer = NULLIF(current_setting('app.login_issuer', true), '')
        AND subject = NULLIF(current_setting('app.login_subject', true), '')
    );
-- As `users` (0025): a workspace reads its members' identities (a password reset picks the password one), never writes.
CREATE POLICY org_member_read ON user_identities FOR SELECT
    USING (
        EXISTS (
            SELECT 1 FROM memberships m
            WHERE m.user_id = user_identities.user_id
              AND m.org_id = current_org_id()
        )
    );
GRANT SELECT, INSERT ON user_identities TO locksmith_app;
GRANT UPDATE (provider, email, email_verified) ON user_identities TO locksmith_app;

CREATE TRIGGER keep_deleted_row BEFORE DELETE ON user_identities
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

-- A new user's first identity, in the same statement (runs as the caller, under the policy above).
CREATE FUNCTION users_first_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO user_identities (user_id, org_id, issuer, subject, email, email_verified, created_at)
    VALUES (NEW.id, NEW.personal_org_id, NEW.issuer, NEW.subject, NEW.email, NEW.email_verified, NEW.created_at);
    RETURN NULL;
END;
$$;
CREATE TRIGGER users_first_identity AFTER INSERT ON users
    FOR EACH ROW EXECUTE FUNCTION users_first_identity();

-- A user is reachable through any of its identities, not only its first one.
DROP POLICY tenant_isolation ON users;
CREATE POLICY tenant_isolation ON users
    USING (
        personal_org_id = current_org_id()
        OR (issuer = NULLIF(current_setting('app.login_issuer', true), '')
            AND subject = NULLIF(current_setting('app.login_subject', true), ''))
        OR id IN (SELECT i.user_id FROM user_identities i
                  WHERE i.issuer = NULLIF(current_setting('app.login_issuer', true), '')
                    AND i.subject = NULLIF(current_setting('app.login_subject', true), ''))
        OR (email_verified
            AND lower(email) = NULLIF(current_setting('app.login_email', true), ''))
    )
    WITH CHECK (
        personal_org_id = current_org_id()
        AND ((issuer = NULLIF(current_setting('app.login_issuer', true), '')
              AND subject = NULLIF(current_setting('app.login_subject', true), ''))
             OR id IN (SELECT i.user_id FROM user_identities i
                       WHERE i.issuer = NULLIF(current_setting('app.login_issuer', true), '')
                         AND i.subject = NULLIF(current_setting('app.login_subject', true), '')))
    );

RESET ROLE;
