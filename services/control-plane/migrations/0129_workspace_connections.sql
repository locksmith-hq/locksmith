-- Connections for the whole workspace (owner 2026-12-20, plan easier-integrations.md): a connection with
-- `all_projects` is used by the syncs of every project of the workspace, those made later included, with no list to
-- keep. Its home project (`project_id`) still holds what its sign-in names (a secret or a typed-in token) and its
-- managers still change or remove it. Only workspace owners and admins turn it on or off (the API checks it); a new
-- connection gets it when an owner or admin makes it. Connections saved before keep their list in
-- `integration_connection_projects`.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE integration_connections ADD COLUMN all_projects boolean NOT NULL DEFAULT false;

RESET ROLE;
