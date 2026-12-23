-- The ledger is looked up by two ids inside `attrs`: the attempt an outcome belongs to (at every relayed call, under the
-- org's head lock) and the session of a gateway event. Both had an index on the JSON expression. Under row-level
-- security Postgres searches an index only with leakproof operators, and `->` and `->>` are not, so the app role never
-- used them: every lookup read all of the org's outcomes, or all of its events, and got slower with each call.
--
-- Both ids become uuid columns, whose equality is leakproof. They are generated from `attrs`, so they cannot disagree
-- with what the record hash covers, and neither the hash nor any writer changes. The indexes on the expressions go
-- first, so the table rewrite does not rebuild them. The rewrite locks the ledger while it runs.
SET LOCAL ROLE locksmith_owner;

DROP INDEX audit_events_outcome_attempt_uidx;
DROP INDEX audit_events_mcp_upstream_outcome_attempt_uidx;
DROP INDEX audit_events_session_idx;

ALTER TABLE audit_events
    -- The attempt this event is the outcome of; NULL for every other kind of event.
    ADD COLUMN outcome_of uuid GENERATED ALWAYS AS (
        CASE WHEN kind IN ('relay.outcome', 'mcp.upstream_outcome')
             THEN (attrs -> 'attempt_id' ->> 'id')::uuid END
    ) STORED,
    -- The agent session a gateway event belongs to (migration 0046).
    ADD COLUMN session_id uuid GENERATED ALWAYS AS ((attrs -> 'session_id' ->> 'id')::uuid) STORED;

-- One attempt never has two outcomes of a kind (migrations 0009 and 0016); the append endpoint looks here first.
CREATE UNIQUE INDEX audit_events_outcome_of_uidx ON audit_events (org_id, outcome_of, kind)
    WHERE outcome_of IS NOT NULL;
-- The session page lists one session's events newest first.
CREATE INDEX audit_events_session_idx ON audit_events (org_id, session_id, seq DESC)
    WHERE session_id IS NOT NULL;

RESET ROLE;
