-- The first sign-in of an identity asks two questions by email: is there a user with this verified address to link it
-- to, and has anyone invited this address. Both slowed down with every user and invite there is.
--
-- * `users`: row-level security searches an index only with leakproof functions, and `lower()` is not one, so the app
--   read every user instead of `users_verified_email_idx`. The address in lower case is now a column generated from
--   `email`, which cannot disagree with it, and text equality is leakproof. The row policy's email clause reads the
--   column too.
-- * `invites`: `has_open_invite` (0123) looks in every workspace, and every index began with the workspace, so it read
--   one from end to end.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE users ADD COLUMN email_key text GENERATED ALWAYS AS (lower(email)) STORED;
DROP INDEX users_verified_email_idx;
CREATE INDEX users_verified_email_idx ON users (email_key) WHERE email_verified AND links_by_email;

ALTER POLICY tenant_isolation ON users
    USING (
        id = NULLIF(current_setting('app.account_user', true), '')::uuid
        OR (issuer = NULLIF(current_setting('app.login_issuer', true), '')
            AND subject = NULLIF(current_setting('app.login_subject', true), ''))
        OR id IN (SELECT i.user_id FROM user_identities i
                  WHERE i.issuer = NULLIF(current_setting('app.login_issuer', true), '')
                    AND i.subject = NULLIF(current_setting('app.login_subject', true), ''))
        OR (email_verified
            AND email_key = NULLIF(current_setting('app.login_email', true), ''))
    );

CREATE INDEX invites_open_email_idx ON invites (email) WHERE accepted_at IS NULL AND revoked_at IS NULL;

RESET ROLE;
