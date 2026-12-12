-- Key management (crates/ls-kms/README.md): keys a project keeps in Locksmith and its agents use without ever holding.
--
-- A key has a spec (what it does: encrypt, sign or MAC, with which algorithm, several post-quantum) and versions.
-- Every version is a 32-byte seed the key's material is derived from. The control plane makes the seed, wraps it
-- with the same key service that wraps secret data keys (binding: org, key id, version, `dek-wrap`) and keeps only
-- the wrapped bytes, plus the public key of an asymmetric spec, which is not secret. Only the gateway unwraps, and
-- only to serve an agent's operation; the seed never leaves it.
--
-- `primary_version` encrypts and signs. Older versions still decrypt and verify, down to `min_version`: raising it
-- retires the versions below (their tokens are refused), and the rows stay. A key `pending_deletion` is unusable
-- until `deletion_at`, when it can still be cancelled; after that it stays `pending_deletion` for good and is
-- never served again. Nothing is deleted for real: a deleted row moves to `deleted_rows` (0028).
--
-- An agent uses a key only through a grant naming it and the operations it may run, until an optional expiry.
--
-- `kms_usage` counts a workspace's successful operations per calendar month (UTC), for the plan limit
-- `kms_operations_per_month`. One row per workspace and month; only the count changes.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE kms_keys (
    id               uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id        text        NOT NULL DEFAULT new_public_id('kms') CHECK (public_id ~ '^kms_[A-Za-z0-9]{14}$'),
    org_id           uuid        NOT NULL REFERENCES orgs (id),
    project_id       uuid        NOT NULL,
    name             text        NOT NULL CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$'),
    description      text        NOT NULL DEFAULT '' CHECK (length(description) <= 500),
    spec             text        NOT NULL CHECK (spec IN ('aes-256-gcm', 'hmac-sha-256', 'x-wing', 'ml-dsa-65',
                                                          'ml-dsa-87', 'ed25519+ml-dsa-65', 'ed25519')),
    state            text        NOT NULL DEFAULT 'enabled'
                                 CHECK (state IN ('enabled', 'disabled', 'pending_deletion')),
    primary_version  integer     NOT NULL DEFAULT 1 CHECK (primary_version >= 1),
    min_version      integer     NOT NULL DEFAULT 1 CHECK (min_version >= 1),
    rotation_days    integer     CHECK (rotation_days BETWEEN 1 AND 3650),
    next_rotation_at timestamptz,
    deletion_at      timestamptz,
    created_by       uuid,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CHECK (min_version <= primary_version),
    CHECK ((rotation_days IS NULL) = (next_rotation_at IS NULL)),
    CHECK ((state = 'pending_deletion') = (deletion_at IS NOT NULL)),
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id) ON DELETE CASCADE,
    UNIQUE (org_id, id),
    UNIQUE (org_id, project_id, name)
);
CREATE UNIQUE INDEX kms_keys_public_id_key ON kms_keys (public_id);
-- The rotation sweep finds due keys without a scan.
CREATE INDEX kms_keys_rotation_idx ON kms_keys (next_rotation_at) WHERE next_rotation_at IS NOT NULL;

CREATE TABLE kms_key_versions (
    org_id       uuid        NOT NULL REFERENCES orgs (id),
    key_id       uuid        NOT NULL,
    version      integer     NOT NULL CHECK (version >= 1),
    -- The A0-7 `dek-wrap` blob of the version's seed: wrapped by the key service, never the seed.
    wrapped_key  bytea       NOT NULL,
    -- The key service key that wrapped it, e.g. `gateway:v1`.
    wrap_key_id  text        NOT NULL,
    -- Asymmetric specs only. Public.
    public_key   bytea,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, key_id, version),
    FOREIGN KEY (org_id, key_id) REFERENCES kms_keys (org_id, id) ON DELETE CASCADE
);

CREATE TABLE kms_key_grants (
    id          uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id   text        NOT NULL DEFAULT new_public_id('kgr') CHECK (public_id ~ '^kgr_[A-Za-z0-9]{14}$'),
    org_id      uuid        NOT NULL REFERENCES orgs (id),
    key_id      uuid        NOT NULL,
    agent_id    uuid        NOT NULL,
    operations  text[]      NOT NULL CHECK (cardinality(operations) > 0 AND operations <@ ARRAY[
                                'encrypt', 'decrypt', 'generate_data_key', 're_encrypt', 'sign', 'verify',
                                'generate_mac', 'verify_mac']::text[]),
    expires_at  timestamptz,
    created_by  uuid,
    created_at  timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (org_id, key_id) REFERENCES kms_keys (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id) ON DELETE CASCADE,
    UNIQUE (org_id, id),
    UNIQUE (org_id, key_id, agent_id)
);
CREATE UNIQUE INDEX kms_key_grants_public_id_key ON kms_key_grants (public_id);
-- The gateway reads an agent's grants; cascades from agents look them up by agent.
CREATE INDEX kms_key_grants_agent_idx ON kms_key_grants (org_id, agent_id);

CREATE TABLE kms_usage (
    org_id      uuid    NOT NULL REFERENCES orgs (id),
    -- The first day of the month (UTC).
    month       date    NOT NULL CHECK (extract(day FROM month) = 1),
    operations  bigint  NOT NULL DEFAULT 0 CHECK (operations >= 0),
    PRIMARY KEY (org_id, month)
);

ALTER TABLE kms_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE kms_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON kms_keys
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
ALTER TABLE kms_key_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE kms_key_versions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON kms_key_versions
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
ALTER TABLE kms_key_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE kms_key_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON kms_key_grants
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
ALTER TABLE kms_usage ENABLE ROW LEVEL SECURITY;
ALTER TABLE kms_usage FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON kms_usage
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());

-- A key's id, project, name and spec never change; its state, versions and schedule do.
GRANT SELECT, INSERT, DELETE ON kms_keys TO locksmith_app;
GRANT UPDATE (description, state, primary_version, min_version, rotation_days, next_rotation_at, deletion_at,
              updated_at) ON kms_keys TO locksmith_app;
-- A version is written once and never changed.
GRANT SELECT, INSERT ON kms_key_versions TO locksmith_app;
GRANT SELECT, INSERT, DELETE ON kms_key_grants TO locksmith_app;
GRANT UPDATE (operations, expires_at) ON kms_key_grants TO locksmith_app;
-- A month's count only goes up.
GRANT SELECT, INSERT ON kms_usage TO locksmith_app;
GRANT UPDATE (operations) ON kms_usage TO locksmith_app;

CREATE TRIGGER keep_deleted_row BEFORE DELETE ON kms_keys
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON kms_key_versions
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON kms_key_grants
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON kms_usage
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER register_public_id AFTER INSERT ON kms_keys
    FOR EACH ROW EXECUTE FUNCTION register_public_id();
CREATE TRIGGER register_public_id AFTER INSERT ON kms_key_grants
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

RESET ROLE;
