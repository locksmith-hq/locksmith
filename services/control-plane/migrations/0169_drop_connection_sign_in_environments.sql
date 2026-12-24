-- The end of 0168: a connection is global or one project's, never an environment's (owner 2026-12-24). Its sign-in and
-- the flow that made it kept an unused `environment_id` for one release, because builds from before 0168 read it in
-- the query that serves every sealed value. No build that runs reads it now.
SET LOCAL ROLE locksmith_owner;

-- The flows' foreign key to `environments` goes with its column.
ALTER TABLE integration_credentials DROP COLUMN environment_id;
ALTER TABLE integration_oauth_flows DROP COLUMN environment_id;

RESET ROLE;
