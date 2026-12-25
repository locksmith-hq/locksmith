-- Comparing a project's environments: which secrets exist in one and not in another. A difference is not always a
-- mistake, and some teams give every environment its own secrets, so both kinds of "on purpose" are kept.
--
-- `compared`: whether the environment takes part. Off, it is left out: a sandbox with names of its own.
-- `unneeded_secrets`: names of the project's secrets this environment does without on purpose. By name, because there is
-- no secret here to point at. They are shown only to those with a role on the project: someone given single secrets of it
-- must not learn the other names.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE environments ADD COLUMN compared boolean NOT NULL DEFAULT true;
ALTER TABLE environments ADD COLUMN unneeded_secrets text[] NOT NULL DEFAULT '{}';

RESET ROLE;
