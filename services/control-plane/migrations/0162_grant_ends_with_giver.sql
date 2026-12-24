-- Whoever may use a key only because it was given to them (a time-limited or withdrawn access grant, a group's) may
-- give it on to an agent identity. Until now the agent kept it for up to six months after their own access ended.
--
-- `ends_with_giver`: the giver's project role did not allow them this key when they gave it, only a grant did, so this
-- grant works only while the giver may still use the key. The API works it out when it is read
-- (`policy::ended_with_giver`); the row stays, so access given back works again. A grant given by role stays false:
-- it belongs to the workspace and outlives its giver, as before. Grants from before this stay as they were.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE agent_grants ADD COLUMN ends_with_giver boolean NOT NULL DEFAULT false;
GRANT UPDATE (ends_with_giver) ON agent_grants TO locksmith_app;

RESET ROLE;
