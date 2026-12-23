-- Every gateway asks every few seconds which agents were deleted in the last hour (`GET /internal/v1/agent-access`).
-- With only the (org_id, at) index that read walks every event of the hour, so it got slower with each call an agent made.
SET LOCAL ROLE locksmith_owner;

CREATE INDEX audit_events_agent_deleted_idx ON audit_events (org_id, at)
    WHERE kind = 'agent.deleted';

RESET ROLE;
