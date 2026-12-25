-- API keys: how a user's scripts call the management API as them (locksmith-roadmap docs/design/api-keys.md).
--
-- * `api_keys`: one key of one user in one workspace. Only the SHA-256 of the key is kept: its 256 random bits cannot be
--   guessed, so no slow hash is needed. `last4` is for the user to tell their keys apart. `access` is the level the
--   key has in each area (`src/authz/key_access.rs`); a request may do what the user may do now and the key allows.
--   The keys of a user who leaves the workspace go with their membership, so they stay dead if the user comes back.
-- * `api_key_projects`: the projects a key with `all_projects = false` works in.
--
-- `orgs.user_api_keys` turns every user's key in the workspace off and on; `orgs.user_api_key_max_days` is the longest a
-- new one may last.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE orgs
    ADD COLUMN user_api_keys boolean NOT NULL DEFAULT true,
    ADD COLUMN user_api_key_max_days integer NOT NULL DEFAULT 365
        CHECK (user_api_key_max_days IN (30, 60, 90, 180, 365));

CREATE TABLE api_keys (
    id            uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id     text        NOT NULL DEFAULT new_public_id('key') CHECK (public_id ~ '^key_[A-Za-z0-9]{14}$'),
    org_id        uuid        NOT NULL REFERENCES orgs (id),
    user_id       uuid        NOT NULL,
    name          text        NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    token_hash    bytea       NOT NULL CHECK (length(token_hash) = 32),
    last4         text        NOT NULL CHECK (length(last4) = 4),
    access        jsonb       NOT NULL CHECK (jsonb_typeof(access) = 'object'),
    all_projects  boolean     NOT NULL,
    allowed_cidrs cidr[]      CHECK (cardinality(allowed_cidrs) BETWEEN 1 AND 20),
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    last_used_at  timestamptz,
    last_used_ip  text        CHECK (length(last_used_ip) <= 64),
    revoked_at    timestamptz,
    replaced_by   uuid,
    UNIQUE (org_id, id),
    -- No key lasts for ever: a year at most.
    CHECK (expires_at <= created_at + interval '366 days'),
    FOREIGN KEY (org_id, user_id) REFERENCES memberships (org_id, user_id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX api_keys_public_id_idx ON api_keys (public_id);
CREATE UNIQUE INDEX api_keys_token_idx ON api_keys (org_id, token_hash);
CREATE INDEX api_keys_user_idx ON api_keys (org_id, user_id);

CREATE TABLE api_key_projects (
    org_id     uuid NOT NULL,
    api_key_id uuid NOT NULL,
    project_id uuid NOT NULL,
    PRIMARY KEY (org_id, api_key_id, project_id),
    FOREIGN KEY (org_id, api_key_id) REFERENCES api_keys (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id) ON DELETE CASCADE
);
CREATE INDEX api_key_projects_project_idx ON api_key_projects (org_id, project_id);

ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON api_keys
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
ALTER TABLE api_key_projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_key_projects FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON api_key_projects
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());

-- What a key may do is fixed when it is made: only its end, its use and its replacement change.
GRANT SELECT, INSERT ON api_keys, api_key_projects TO locksmith_app;
GRANT UPDATE (expires_at, last_used_at, last_used_ip, revoked_at, replaced_by) ON api_keys TO locksmith_app;

CREATE TRIGGER register_public_id AFTER INSERT ON api_keys
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

-- Nothing is deleted for real (0028).
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON api_keys
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON api_key_projects
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

RESET ROLE;
