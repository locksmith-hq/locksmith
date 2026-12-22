-- Connections that belong to the workspace, with no project (owner 2026-12-22, plan easier-integrations.md): an owner
-- or admin connects another system before any project exists, and the connection outlives every project.
--
-- `project_id` is NULL for one. It is changed and removed by those who manage the workspace's connections (the
-- permission `connections.manage`), and used by the syncs of every project (`all_projects`) or of the projects it is
-- shared with (`integration_connection_projects`). Connections saved before keep their home project.
--
-- What it signs in with has no project either: a token typed in the browser and an OAuth token set are sealed to the
-- workspace's own seal key, a row of `environment_seal_keys` with no project and no environment. The key's signature
-- and its KMS binding name the org's id where an environment key's name the environment's, so it can never pass for
-- the key of an environment. A secret of a project is never such a connection's sign-in (the API refuses it).
SET LOCAL ROLE locksmith_owner;

ALTER TABLE environment_seal_keys ALTER COLUMN project_id DROP NOT NULL;
ALTER TABLE environment_seal_keys ALTER COLUMN environment_id DROP NOT NULL;
ALTER TABLE environment_seal_keys ADD CONSTRAINT environment_seal_keys_home_check
    CHECK ((project_id IS NULL) = (environment_id IS NULL));
CREATE UNIQUE INDEX environment_seal_keys_one_active_workspace
    ON environment_seal_keys (org_id) WHERE status = 'active' AND environment_id IS NULL;

ALTER TABLE integration_connections ALTER COLUMN project_id DROP NOT NULL;
CREATE UNIQUE INDEX integration_connections_workspace_name_key
    ON integration_connections (org_id, name) WHERE project_id IS NULL;

ALTER TABLE integration_checks ALTER COLUMN project_id DROP NOT NULL;

ALTER TABLE integration_credentials ALTER COLUMN project_id DROP NOT NULL;
ALTER TABLE integration_credentials ALTER COLUMN environment_id DROP NOT NULL;
ALTER TABLE integration_credentials ADD CONSTRAINT integration_credentials_home_check
    CHECK ((project_id IS NULL) = (environment_id IS NULL));

ALTER TABLE integration_oauth_flows ALTER COLUMN project_id DROP NOT NULL;
ALTER TABLE integration_oauth_flows ALTER COLUMN environment_id DROP NOT NULL;
ALTER TABLE integration_oauth_flows ADD CONSTRAINT integration_oauth_flows_home_check
    CHECK ((project_id IS NULL) = (environment_id IS NULL));

RESET ROLE;
