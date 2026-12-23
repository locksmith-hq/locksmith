-- Kubernetes sync (plan easier-integrations.md, slice S8): a cluster pulls one environment's secrets.
--
-- The operator in the cluster holds a 32-byte cluster key that no server sees, like a share link's (0051). A row
-- holds only:
-- * `lookup_hash`: SHA-256 of the lookup the operator sends (itself a hash of the cluster key), to find the cluster;
-- * `public_key`: the cluster key's X-Wing (hybrid post-quantum) public half.
-- `kubernetes_cluster_keys` keeps each version's data key once the gateway has sealed it to that public key, so a
-- cluster that pulls every minute costs the gateway nothing until a value changes. Removing a cluster empties them.
--
-- Pulling (`app.cluster_lookup`, hex): exactly the live cluster with that lookup is visible, whatever org is bound.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE kubernetes_clusters (
    id              uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id       text        NOT NULL DEFAULT new_public_id('kcl') CHECK (public_id ~ '^kcl_[A-Za-z0-9]{14}$'),
    org_id          uuid        NOT NULL REFERENCES orgs (id),
    project_id      uuid        NOT NULL,
    environment_id  uuid        NOT NULL,
    name            text        NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    lookup_hash     bytea       NOT NULL UNIQUE CHECK (octet_length(lookup_hash) = 32),
    public_key      bytea       NOT NULL CHECK (octet_length(public_key) = 1216),
    created_by      uuid        REFERENCES users (id),
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_pulled_at  timestamptz,
    removed_at      timestamptz,
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, project_id, environment_id)
        REFERENCES environments (org_id, project_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX kubernetes_clusters_public_id_key ON kubernetes_clusters (public_id);
CREATE INDEX kubernetes_clusters_environment_idx ON kubernetes_clusters (org_id, project_id, environment_id);

CREATE TABLE kubernetes_cluster_keys (
    org_id          uuid        NOT NULL,
    cluster_id      uuid        NOT NULL,
    secret_id       uuid        NOT NULL,
    version         integer     NOT NULL CHECK (version >= 1),
    -- HPKE (X-Wing) blob: header 20, enc 1120, sealed key 32, tag 16. Emptied when the cluster is removed.
    wrapped_dek     bytea       CHECK (octet_length(wrapped_dek) = 1188),
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (cluster_id, secret_id, version),
    FOREIGN KEY (org_id, cluster_id) REFERENCES kubernetes_clusters (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, secret_id) REFERENCES secrets (org_id, id) ON DELETE CASCADE
);
CREATE INDEX kubernetes_cluster_keys_secret_idx ON kubernetes_cluster_keys (org_id, secret_id);

ALTER TABLE kubernetes_clusters ENABLE ROW LEVEL SECURITY;
ALTER TABLE kubernetes_clusters FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON kubernetes_clusters
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
CREATE POLICY pull_by_lookup ON kubernetes_clusters FOR SELECT
    USING (
        lookup_hash = decode(NULLIF(current_setting('app.cluster_lookup', true), ''), 'hex')
        AND removed_at IS NULL
    );

ALTER TABLE kubernetes_cluster_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE kubernetes_cluster_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON kubernetes_cluster_keys
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());

-- Added, listed, pulled from and removed; never pointed at another environment or key.
GRANT SELECT, INSERT, DELETE ON kubernetes_clusters TO locksmith_app;
GRANT UPDATE (last_pulled_at, removed_at) ON kubernetes_clusters TO locksmith_app;
GRANT SELECT, INSERT, DELETE ON kubernetes_cluster_keys TO locksmith_app;
GRANT UPDATE (wrapped_dek) ON kubernetes_cluster_keys TO locksmith_app;

CREATE TRIGGER register_public_id AFTER INSERT ON kubernetes_clusters
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

-- Nothing is deleted for real (0028).
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON kubernetes_clusters
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON kubernetes_cluster_keys
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

RESET ROLE;
