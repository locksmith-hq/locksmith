-- States that end by themselves.
--
-- * `agent_approvals.state` loses `withdrawn`: nothing ever set it (an agent's approvals go with the agent), so no row has
--   it.
-- * A provider sign-in nobody finished is closed by the notification pass (`src/api/integration_oauth.rs`), which also
--   empties its code verifier. The index finds those still open.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE agent_approvals DROP CONSTRAINT agent_approvals_state_check;
ALTER TABLE agent_approvals ADD CONSTRAINT agent_approvals_state_check
    CHECK (state IN ('open', 'approved', 'denied', 'expired'));

CREATE INDEX integration_oauth_flows_open ON integration_oauth_flows (org_id, created_at)
    WHERE status IN ('created', 'started', 'exchanging');

RESET ROLE;
