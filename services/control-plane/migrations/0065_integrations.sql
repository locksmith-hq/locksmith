-- Secrets-provider integrations (roadmap docs/design/secrets-provider-integrations.md, slices IN3 and IN4).
--
-- A connection is how Locksmith signs in to another system (a CI service, a hosting platform, a cloud secret store)
-- for one project. Its secret sign-in fields are never stored here: each names a secret of the same project
-- (`credentials`: field -> {"secret_id": uuid}), which only the gateway can open, like every other value. Fields that
-- are not secret (`{"text": ...}`) and the provider's non-secret settings (`config`) are plain.
--
-- A sync copies one environment of the project to a place in that system (`scope`: the repository, the app, the
-- path) one way: Locksmith is the source. `managed` lists the remote names the sync wrote, so a later run deletes or
-- updates only those and never touches entries someone else made. The gateway runs it; this API records the result
-- (`state`, `last_error` as a short code, `last_report` as counts and names, never a value).
SET LOCAL ROLE locksmith_owner;

CREATE TABLE integration_connections (
    id           uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id    text        NOT NULL DEFAULT new_public_id('cnx') CHECK (public_id ~ '^cnx_[A-Za-z0-9]{14}$'),
    org_id       uuid        NOT NULL REFERENCES orgs (id),
    project_id   uuid        NOT NULL,
    name         text        NOT NULL CHECK (btrim(name) <> '' AND length(name) <= 100),
    provider     text        NOT NULL CHECK (provider ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    auth_method  text        NOT NULL CHECK (auth_method ~ '^[a-z0-9-]{1,40}$'),
    config       jsonb       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(config) = 'object'),
    credentials  jsonb       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(credentials) = 'object'),
    created_by   uuid,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id) ON DELETE CASCADE,
    UNIQUE (org_id, id),
    UNIQUE (org_id, project_id, name)
);
CREATE UNIQUE INDEX integration_connections_public_id_key ON integration_connections (public_id);

CREATE TABLE integration_syncs (
    id             uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id      text        NOT NULL DEFAULT new_public_id('syn') CHECK (public_id ~ '^syn_[A-Za-z0-9]{14}$'),
    org_id         uuid        NOT NULL REFERENCES orgs (id),
    project_id     uuid        NOT NULL,
    environment_id uuid        NOT NULL,
    connection_id  uuid        NOT NULL,
    name           text        NOT NULL CHECK (btrim(name) <> '' AND length(name) <= 100),
    scope          jsonb       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(scope) = 'object'),
    options        jsonb       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(options) = 'object'),
    auto_sync      boolean     NOT NULL DEFAULT true,
    managed        jsonb       NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(managed) = 'array'),
    state          text        NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'running', 'ok', 'failed')),
    -- Set when a value of the environment changed after the last run started.
    stale          boolean     NOT NULL DEFAULT true,
    last_run_at    timestamptz,
    last_error     text        CHECK (last_error ~ '^[a-z_]{1,40}$'),
    last_report    jsonb,
    created_by     uuid,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, project_id, environment_id)
        REFERENCES environments (org_id, project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, connection_id) REFERENCES integration_connections (org_id, id) ON DELETE CASCADE,
    UNIQUE (org_id, project_id, name)
);
CREATE UNIQUE INDEX integration_syncs_public_id_key ON integration_syncs (public_id);
CREATE INDEX integration_syncs_environment_idx ON integration_syncs (org_id, environment_id);
CREATE INDEX integration_syncs_connection_idx ON integration_syncs (org_id, connection_id);

ALTER TABLE integration_connections ENABLE ROW LEVEL SECURITY;
ALTER TABLE integration_connections FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON integration_connections
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON integration_connections TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON integration_connections
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER register_public_id AFTER INSERT ON integration_connections
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

ALTER TABLE integration_syncs ENABLE ROW LEVEL SECURITY;
ALTER TABLE integration_syncs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON integration_syncs
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON integration_syncs TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON integration_syncs
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER register_public_id AFTER INSERT ON integration_syncs
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

-- A new value, or a deleted secret, makes the environment's syncs stale.
CREATE FUNCTION mark_syncs_stale() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    UPDATE integration_syncs SET stale = true
     WHERE org_id = OLD.org_id AND environment_id = OLD.environment_id AND NOT stale;
    RETURN NULL;
END
$$;
CREATE FUNCTION mark_syncs_stale_on_version() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    UPDATE integration_syncs y SET stale = true
      FROM secrets s
     WHERE s.org_id = NEW.org_id AND s.id = NEW.secret_id
       AND y.org_id = s.org_id AND y.environment_id = s.environment_id AND NOT y.stale;
    RETURN NULL;
END
$$;
-- A rename (or a move) changes what a sync writes: the old name goes, the new one comes.
CREATE FUNCTION mark_syncs_stale_on_rename() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    UPDATE integration_syncs SET stale = true
     WHERE org_id = NEW.org_id AND environment_id IN (OLD.environment_id, NEW.environment_id) AND NOT stale;
    RETURN NULL;
END
$$;
CREATE TRIGGER mark_syncs_stale_on_rename AFTER UPDATE OF name, environment_id ON secrets
    FOR EACH ROW WHEN (OLD.name IS DISTINCT FROM NEW.name OR OLD.environment_id IS DISTINCT FROM NEW.environment_id)
    EXECUTE FUNCTION mark_syncs_stale_on_rename();
CREATE TRIGGER mark_syncs_stale AFTER DELETE ON secrets
    FOR EACH ROW EXECUTE FUNCTION mark_syncs_stale();
CREATE TRIGGER mark_syncs_stale AFTER INSERT ON secret_versions
    FOR EACH ROW EXECUTE FUNCTION mark_syncs_stale_on_version();
