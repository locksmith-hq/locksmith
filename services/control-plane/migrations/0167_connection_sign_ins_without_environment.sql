-- A connection is global or one project's, never an environment's (owner 2026-12-24). A project's connection still kept
-- its typed-in token, and the token set of its OAuth sign-in, under one of the project's environments, whose seal key
-- they were sealed to. Every sign-in is now sealed to the workspace's own seal key (0140), and `project_id` alone says
-- whose connections may name it.
--
-- `key_id` names the seal key by itself, so a sign-in sealed before still opens with the environment's key it names,
-- until it is replaced (an OAuth one at its next refresh). The API does not delete an environment while a connection's
-- sign-in is sealed to one of its keys.
SET LOCAL ROLE locksmith_owner;

-- The foreign keys and the checks that tied the two columns together go with the column.
ALTER TABLE integration_credentials DROP COLUMN environment_id;
ALTER TABLE integration_oauth_flows DROP COLUMN environment_id;

RESET ROLE;
