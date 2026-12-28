-- A session is one conversation of an agent, by the id that the agent itself gives to it (owner, 2026-12-28): the same id
-- that its hooks and its recordings say. It stays the same when the agent signs in again, when it starts again and goes
-- on with the conversation, and whatever it uses.
--
-- * `conversation`: that id. Agents say it with their calls (`src/api/agent_sessions.rs` lists how). It is a claim of the
--   agent, so it only ever tells apart the sessions of that one agent.
-- * `own_token`: the token id a session goes by when nobody said its conversation. It is of that token alone: what else
--   the agent did at the time is not known to belong to it.
-- * `tokens`: the ids of the tokens it was used with that may still verify. Revoking a session refuses all of them.
-- * `call_ids`: the ids of the calls that the agent's hook said are of this conversation, the newest 64. A call that
--   comes with its own id only is found by it.
--
-- A session opens when it is first used, not when a token is made, so what made it one connection goes: the chain of
-- tokens and its end, and the credential that started it. Four columns that nothing ever filled go too.
--
-- What was recorded so far does not say its conversation. It goes, without a copy in `deleted_rows` (owner, 2026-12-28).
SET LOCAL ROLE locksmith_owner;

TRUNCATE agent_sessions;

DROP INDEX agent_sessions_token_key;
DROP INDEX agent_sessions_earlier_jtis_idx;
DROP INDEX agent_sessions_credential_idx;
DROP INDEX agent_sessions_parent_idx;
DROP INDEX agent_sessions_originator_idx;

ALTER TABLE agent_sessions
    DROP COLUMN token_jti,
    DROP COLUMN earlier_jtis,
    DROP COLUMN credential_id,
    DROP COLUMN expires_at,
    DROP COLUMN acting_user_id,
    DROP COLUMN dpop_jkt,
    DROP COLUMN parent_session_id,
    DROP COLUMN originator_agent_id,
    DROP COLUMN hop_count,
    ADD COLUMN conversation text   CHECK (conversation ~ '^[A-Za-z0-9_.:-]{1,200}$'),
    ADD COLUMN own_token    uuid,
    ADD COLUMN tokens       uuid[] NOT NULL CHECK (cardinality(tokens) >= 1),
    ADD COLUMN call_ids     text[] NOT NULL DEFAULT '{}' CHECK (cardinality(call_ids) <= 64),
    ADD CHECK ((conversation IS NULL) = (own_token IS NOT NULL));

-- A conversation that goes on after its session was revoked is a new session.
CREATE UNIQUE INDEX agent_sessions_conversation_key ON agent_sessions (org_id, agent_id, conversation)
    WHERE revoked_at IS NULL AND conversation IS NOT NULL;
CREATE UNIQUE INDEX agent_sessions_own_token_key ON agent_sessions (org_id, own_token) WHERE own_token IS NOT NULL;

-- Every gateway asks every few seconds whether all sessions were revoked in the last hour: a token that no call came with
-- yet is in no session, so that revoke goes by its time.
CREATE INDEX audit_events_session_revoked_idx ON audit_events (org_id, at) WHERE kind = 'session.revoked';

GRANT UPDATE (tokens, call_ids) ON agent_sessions TO locksmith_app;

RESET ROLE;
