-- The devices a user signs in to the console from (locksmith-roadmap docs/design/signed-in-devices.md).
--
-- * `user_devices`: one browser on one machine, remembered for months. Recognized by a random cookie that opens nothing;
--   `token_hash` is SHA-256 of the user's id and that cookie, so two users of one computer have unrelated rows.
--   `user_agent` and `ua_*` are what the browser sent, as sent: its name is worked out when the list is read.
--   Signing a device out from the list sets `forgotten_at`; the same browser is then a new device.
-- * `user_sign_ins`: one sign-in on a device. `sign_in` is the issuer's sign-in, as in `proven_sign_ins`. `revoked_at`:
--   signed out from another device, so the issuer's own session must not let that browser back in without its password.
--
-- What is signed in now is not here: only the session store knows (`src/console_sessions`). Both tables belong to the
-- user's account, outside every workspace: no workspace admin reads them.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE user_devices (
    id            uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id     text        NOT NULL DEFAULT new_public_id('dev') CHECK (public_id ~ '^dev_[A-Za-z0-9]{14}$'),
    user_id       uuid        NOT NULL REFERENCES users (id),
    token_hash    bytea       NOT NULL CHECK (length(token_hash) = 32),
    user_agent    text        CHECK (length(user_agent) <= 512),
    ua_brands     text        CHECK (length(ua_brands) <= 512),
    ua_platform   text        CHECK (length(ua_platform) <= 64),
    ua_mobile     boolean,
    ua_tablet     boolean     NOT NULL DEFAULT false,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    last_ip       text        CHECK (length(last_ip) <= 64),
    last_location text        CHECK (length(last_location) <= 128),
    forgotten_at  timestamptz,
    UNIQUE (user_id, id)
);
CREATE UNIQUE INDEX user_devices_public_id_idx ON user_devices (public_id);
CREATE UNIQUE INDEX user_devices_known_idx ON user_devices (user_id, token_hash) WHERE forgotten_at IS NULL;

CREATE TABLE user_sign_ins (
    id           uuid        PRIMARY KEY DEFAULT uuidv7(),
    user_id      uuid        NOT NULL REFERENCES users (id),
    device_id    uuid        NOT NULL,
    sign_in      bytea       NOT NULL CHECK (length(sign_in) = 32),
    signed_in_at timestamptz NOT NULL DEFAULT now(),
    revoked_at   timestamptz,
    FOREIGN KEY (user_id, device_id) REFERENCES user_devices (user_id, id)
);
CREATE INDEX user_sign_ins_device_idx ON user_sign_ins (user_id, device_id);
CREATE INDEX user_sign_ins_sign_in_idx ON user_sign_ins (user_id, sign_in);

ALTER TABLE user_devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_devices FORCE ROW LEVEL SECURITY;
CREATE POLICY account_isolation ON user_devices
    USING (user_id = NULLIF(current_setting('app.account_user', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.account_user', true), '')::uuid);
ALTER TABLE user_sign_ins ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_sign_ins FORCE ROW LEVEL SECURITY;
CREATE POLICY account_isolation ON user_sign_ins
    USING (user_id = NULLIF(current_setting('app.account_user', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.account_user', true), '')::uuid);

GRANT SELECT, INSERT ON user_devices, user_sign_ins TO locksmith_app;
GRANT UPDATE (user_agent, ua_brands, ua_platform, ua_mobile, ua_tablet, last_seen_at, last_ip, last_location, forgotten_at)
    ON user_devices TO locksmith_app;
GRANT UPDATE (revoked_at) ON user_sign_ins TO locksmith_app;

CREATE TRIGGER register_public_id AFTER INSERT ON user_devices
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

-- Nothing is deleted for real (0028).
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON user_devices
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON user_sign_ins
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

RESET ROLE;
