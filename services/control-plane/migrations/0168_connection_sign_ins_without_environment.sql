-- A connection is global or one project's, never an environment's (owner 2026-12-24). A project's connection still kept
-- its typed-in token, and the token set of its OAuth sign-in, under one of the project's environments, whose seal key
-- they were sealed to. Every sign-in is now sealed to the workspace's own seal key (0140), and `project_id` alone says
-- whose connections may name it.
--
-- `key_id` names the seal key by itself, so a sign-in sealed before still opens with the environment's key it names,
-- until it is replaced (an OAuth one at its next refresh). The API does not delete an environment while a connection's
-- sign-in is sealed to one of its keys.
--
-- `environment_id` stays on both tables for one release, unused and empty on new rows: builds from before this one read
-- it in the query that serves every sealed value, a project's secrets included. A later migration drops it.
SET LOCAL ROLE locksmith_owner;

-- They refused a project's sign-in that names no environment.
ALTER TABLE integration_credentials DROP CONSTRAINT integration_credentials_home_check;
ALTER TABLE integration_oauth_flows DROP CONSTRAINT integration_oauth_flows_home_check;
-- An old row no longer holds on to its environment: the key it names does, in the API's check.
ALTER TABLE integration_credentials
    DROP CONSTRAINT integration_credentials_org_id_project_id_environment_id_fkey;

RESET ROLE;
