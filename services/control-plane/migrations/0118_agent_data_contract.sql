-- Agent data model v2, slice V7 (roadmap docs/design/agent-data-model-v2.md, owner decisions DM-1..DM-6, 2026-12-19):
-- the contract. What slices V2 to V4 kept only so builds from before them kept working goes.
--
-- * `agents.enrollment_hash`, `signed_in_until` and `sign_in_reminded_at` (V2): an agent's secret, its sign-in's end
--   and the reminder before it live on its credential (`agent_credentials.secret_hash`, `expires_at`,
--   `reminded_at`). The trigger that copied them across goes; writers call `agent_new_secret` instead, which revokes
--   the live secret or sign-in and starts a new one, carrying its address allow-list over.
-- * `agent_scope_grants` and the trigger that mirrored its writes (V4): every grant is in `agent_grants`.
-- * `agent_grants_org_id_agent_id_secret_id_mode_key` (V4): kept through the V4 rollout for builds that named it;
--   `agent_grants_target_key` is the grant's key.
-- * `agent_sessions.kind` and `slug` (V3): what a session used is in `used`, and in its gateway events.
--
-- Not here: `platform_agents` and `workload_identities.agent_id` still have writers (the platform sign-in, the trust
-- policy API); `workload_identities.conditions` also narrows a platform's sign-ins, so it stays; the MCP call columns
-- of `mcp_requests` stay while held MCP calls still ask there.
SET LOCAL ROLE locksmith_owner;

DROP TRIGGER agent_credential_from_agent ON agents;
DROP FUNCTION agent_credential_from_agent();
DROP INDEX IF EXISTS agents_sign_in_ending_idx;
ALTER TABLE agents
    DROP COLUMN enrollment_hash,
    DROP COLUMN signed_in_until,
    DROP COLUMN sign_in_reminded_at;
-- The sign-in reminder's lookup.
CREATE INDEX agent_credentials_ending_idx ON agent_credentials (org_id, expires_at)
    WHERE kind = 'oauth' AND revoked_at IS NULL AND reminded_at IS NULL;

-- A new secret or sign-in for an agent: the live one is revoked (kept, so the ledger can name it) and a new one
-- starts. `oauth_days`: an MCP client's sign-in of that many days; without it a user's agent gets a sign-in with no
-- end yet (its code exchange sets one) and a service agent a secret of the workspace's service secret length. The
-- allow-list carries over. Runs as the caller, inside its org-bound transaction; answers the new credential's id.
CREATE FUNCTION agent_new_secret(p_agent uuid, p_hash text, p_oauth_days integer) RETURNS uuid
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    a       agents%ROWTYPE;
    cidrs   cidr[];
    kind_to text;
    ends    timestamptz;
    made    uuid;
BEGIN
    SELECT * INTO a FROM agents WHERE id = p_agent;
    IF NOT FOUND OR a.kind = 'platform' THEN
        RETURN NULL;
    END IF;
    UPDATE agent_credentials SET revoked_at = now()
     WHERE org_id = a.org_id AND agent_id = a.id AND kind IN ('secret', 'oauth') AND revoked_at IS NULL
    RETURNING allowed_cidrs INTO cidrs;
    IF p_oauth_days IS NOT NULL THEN
        kind_to := 'oauth';
        ends := now() + make_interval(days => p_oauth_days);
    ELSIF a.kind = 'user' THEN
        kind_to := 'oauth';
        ends := NULL;
    ELSE
        kind_to := 'secret';
        ends := now() + make_interval(days => (SELECT o.service_credential_days FROM orgs o WHERE o.id = a.org_id));
    END IF;
    INSERT INTO agent_credentials (org_id, agent_id, kind, secret_hash, expires_at, allowed_cidrs, created_by)
    VALUES (a.org_id, a.id, kind_to, p_hash, ends, cidrs, a.created_by)
    RETURNING id INTO made;
    RETURN made;
END
$$;
GRANT EXECUTE ON FUNCTION agent_new_secret(uuid, text, integer) TO locksmith_app;

DROP TRIGGER agent_scope_grants_to_agent_grants ON agent_scope_grants;
DROP FUNCTION agent_scope_grants_to_agent_grants();
DROP TABLE agent_scope_grants;
ALTER TABLE agent_grants DROP CONSTRAINT agent_grants_org_id_agent_id_secret_id_mode_key;

ALTER TABLE agent_sessions
    DROP COLUMN kind,
    DROP COLUMN slug;

RESET ROLE;
