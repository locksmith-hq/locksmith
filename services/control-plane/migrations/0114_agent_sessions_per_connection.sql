-- Agent data model v2, slice V3 (roadmap docs/design/agent-data-model-v2.md, owner decisions DM-1..DM-6 and DM-2,
-- 2026-12-19): a session is one connection, not one token used for one binding.
--
-- Until now a session was one agent token used for one kind on one slug (0026, 0046), so one Claude Code connection
-- showed as several sessions, and a refresh started new ones. From here a session is one token chain from one
-- credential: the token mint opens it, and a refresh with the same credential moves `token_jti` on (the token it
-- replaces stays recognised in `earlier_jtis` while it can still verify). The gateway heartbeat finds a session by any
-- of its tokens, and revoking a session refuses all of them.
--
-- * `credential_id`: the credential that opened it (`agent_credentials`, V2). NULL for a session first seen by the
--   gateway (a token minted before this slice).
-- * `expires_at`: the end of the chain, the newest token's expiry. `revoked_by`: who revoked it.
-- * `acting_user_id`: for a user's agent, its user, copied when the session starts, for the ledger.
-- * `used`: the kinds and bindings it used (`kind:slug`, at most 16), for the Sessions list. The full record of what a
--   session did stays the ledger's (every gateway event carries `session_id`, 0046).
-- * `dpop_jkt`, `parent_session_id`, `originator_agent_id`, `hop_count`: room for key-bound tokens and agent-to-agent
--   delegation. Nothing fills them yet.
--
-- `kind` and `slug` are no longer written; slice V7 drops them. Existing rows of one token are folded into one session
-- (the oldest), the others are kept in `deleted_rows` like every delete (0028).
SET LOCAL ROLE locksmith_owner;

ALTER TABLE agent_sessions
    ADD COLUMN credential_id       uuid,
    -- Every earlier token of the chain that may still verify, oldest first. A refresh once the newest token has
    -- expired (and its leeway passed) clears it: the earlier ones expired before it. When it is full, the next token
    -- starts a new session instead, so no live token ever drops out of its session.
    ADD COLUMN earlier_jtis        uuid[]      NOT NULL DEFAULT '{}'
        CHECK (cardinality(earlier_jtis) <= 32),
    ADD COLUMN expires_at          timestamptz,
    ADD COLUMN revoked_by          uuid,
    ADD COLUMN acting_user_id      uuid,
    ADD COLUMN used                text[]      NOT NULL DEFAULT '{}'
        CHECK (cardinality(used) <= 16),
    ADD COLUMN dpop_jkt            text        CHECK (dpop_jkt IS NULL OR dpop_jkt ~ '^[A-Za-z0-9_-]{43}$'),
    ADD COLUMN parent_session_id   uuid,
    ADD COLUMN originator_agent_id uuid,
    ADD COLUMN hop_count           integer     NOT NULL DEFAULT 0 CHECK (hop_count BETWEEN 0 AND 16),
    ALTER COLUMN kind DROP NOT NULL,
    ALTER COLUMN slug DROP NOT NULL,
    ADD FOREIGN KEY (org_id, credential_id) REFERENCES agent_credentials (org_id, id)
        ON DELETE SET NULL (credential_id),
    ADD FOREIGN KEY (org_id, parent_session_id) REFERENCES agent_sessions (org_id, id)
        ON DELETE SET NULL (parent_session_id),
    ADD FOREIGN KEY (org_id, originator_agent_id) REFERENCES agents (org_id, id)
        ON DELETE SET NULL (originator_agent_id);

-- `agent_sessions` is FORCE'd and the migration role has no tenant bound, so lift FORCE for these statements and
-- restore it (same transaction, so it is never observable), as 0046 does.
ALTER TABLE agent_sessions NO FORCE ROW LEVEL SECURITY;
ALTER TABLE agents NO FORCE ROW LEVEL SECURITY;
WITH g AS (
    SELECT org_id, token_jti,
           (array_agg(id ORDER BY started_at, id))[1] AS keep,
           sum(calls) AS calls_all,
           max(last_seen_at) AS seen_all,
           min(started_at) AS started_all,
           min(revoked_at) AS revoked_any,
           (array_agg(DISTINCT kind || ':' || slug))[1:16] AS used_all
    FROM agent_sessions
    GROUP BY org_id, token_jti
)
UPDATE agent_sessions s
   SET calls = g.calls_all, last_seen_at = g.seen_all, started_at = g.started_all,
       revoked_at = coalesce(s.revoked_at, g.revoked_any),
       used = coalesce(g.used_all, '{}'),
       expires_at = g.started_all + interval '15 minutes',
       acting_user_id = (SELECT a.owner_user_id FROM agents a WHERE a.id = s.agent_id)
  FROM g
 WHERE s.id = g.keep;
DELETE FROM agent_sessions s
 USING (SELECT id, row_number() OVER (PARTITION BY org_id, token_jti ORDER BY started_at, id) AS n
          FROM agent_sessions) d
 WHERE d.id = s.id AND d.n > 1;
ALTER TABLE agents FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_sessions FORCE ROW LEVEL SECURITY;

-- A writer that does not know the column (an older gateway path, a paid build's test) gets one token's lifetime.
ALTER TABLE agent_sessions ALTER COLUMN expires_at SET DEFAULT now() + interval '15 minutes',
                           ALTER COLUMN expires_at SET NOT NULL;
DROP INDEX agent_sessions_use_key;
DROP INDEX agent_sessions_jti_idx;
-- One session per token; the gateway finds it by the token's id or, for a token a refresh replaced, in
-- `earlier_jtis`.
CREATE UNIQUE INDEX agent_sessions_token_key ON agent_sessions (org_id, token_jti);
CREATE INDEX agent_sessions_earlier_jtis_idx ON agent_sessions USING gin (earlier_jtis)
    WHERE cardinality(earlier_jtis) > 0;
-- The token mint continues the credential's newest open session.
CREATE INDEX agent_sessions_credential_idx ON agent_sessions (org_id, credential_id, expires_at DESC)
    WHERE credential_id IS NOT NULL AND revoked_at IS NULL;

GRANT UPDATE (token_jti, earlier_jtis, expires_at, revoked_by, used) ON agent_sessions TO locksmith_app;

RESET ROLE;
