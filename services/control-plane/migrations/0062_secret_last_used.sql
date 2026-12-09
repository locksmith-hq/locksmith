-- When an agent last used a secret through the gateway (self-host trial 2, finding 3). The API sets it when the gateway
-- records a use (`relay.attempt`, `git.fetch`, `git.push`, `aws.credentials.issued`, `db.session_opened`), at most once a
-- minute per secret, and the console shows it as "Last used" on the Secrets and Bindings pages and counts idle secrets
-- on Home. `locksmith_app` already updates `secrets` (migration 0002).
SET LOCAL ROLE locksmith_owner;

ALTER TABLE secrets ADD COLUMN last_used_at timestamptz;

RESET ROLE;
