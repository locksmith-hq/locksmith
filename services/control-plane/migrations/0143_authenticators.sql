-- Authenticator apps (TOTP, RFC 6238) as the second step of a sign-in, in place of a code by email.
--
-- One live row per user. The app's secret is kept encrypted (AES-256-GCM under a key only the API's configuration
-- holds), because checking a code needs it; it is emptied when the authenticator is removed. `last_step` is the last
-- 30-second step a code was accepted for, so a code works once. `tries` counts wrong codes since `tries_since`;
-- before the first right code, 5 wrong ones close the setup.
-- Recovery codes are kept as SHA-256 of 80 random bits, and leave the array when used. Belongs to the user's account,
-- like `email_codes` (0122).
SET LOCAL ROLE locksmith_owner;

CREATE TABLE authenticators (
    id              uuid        PRIMARY KEY,
    user_id         uuid        NOT NULL REFERENCES users (id),
    sealed_secret   bytea,
    -- The sign-in that started the setup (its SHA-256, like `proven_sign_ins`): only that one can finish it.
    set_up_in       bytea       NOT NULL,
    recovery_hashes bytea[]     NOT NULL DEFAULT '{}',
    last_step       bigint      NOT NULL DEFAULT 0,
    tries           smallint    NOT NULL DEFAULT 0 CHECK (tries >= 0),
    tries_since     timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    -- Empty until the first code from the app is entered: until then nothing asks for it.
    confirmed_at    timestamptz,
    removed_at      timestamptz,
    CHECK ((sealed_secret IS NULL) = (removed_at IS NOT NULL))
);
CREATE UNIQUE INDEX authenticators_live_idx ON authenticators (user_id) WHERE removed_at IS NULL;

ALTER TABLE authenticators ENABLE ROW LEVEL SECURITY;
ALTER TABLE authenticators FORCE ROW LEVEL SECURITY;
CREATE POLICY account_isolation ON authenticators
    USING (user_id = NULLIF(current_setting('app.account_user', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.account_user', true), '')::uuid);
GRANT SELECT, INSERT ON authenticators TO locksmith_app;
GRANT UPDATE (sealed_secret, recovery_hashes, last_step, tries, tries_since, confirmed_at, removed_at)
    ON authenticators TO locksmith_app;

-- Nothing is deleted for real (0028).
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON authenticators
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

RESET ROLE;
