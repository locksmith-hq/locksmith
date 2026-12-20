-- "Service agent" is now "agent identity" (owner decision, 2026-12-20): the industry name for an agent with its own
-- credential and no user behind it. The data says so too:
--
-- * `agents.kind`: `service` becomes `agent_identity` (with `user` and `platform`), and the default with it.
-- * `orgs.service_credential_days` becomes `agent_identity_credential_days`; `agent_new_secret` reads the new name.
-- * `policy_settings.policy_key`: `service_grants_expire` becomes `agent_identity_grants_expire`.
-- * `mcp_access_rules.subject_kind`: `service_agents` becomes `agent_identities`.
-- * `mcp_servers.default_service_read`, `_write` and `_destructive` become `default_agent_identity_*`.
--
-- Rows are rewritten in place. Rows already in `deleted_rows` and events already in the audit ledger keep the words
-- they were written with.
SET LOCAL ROLE locksmith_owner;

-- The checks that name the old words were left unnamed (0043, 0074, 0103, 0109): found by what they say.
DO $$
DECLARE
    r record;
    n int := 0;
BEGIN
    FOR r IN
        SELECT conrelid::regclass AS tbl, conname FROM pg_constraint
        WHERE contype = 'c'
          AND conrelid IN ('agents'::regclass, 'orgs'::regclass, 'policy_settings'::regclass,
                           'mcp_access_rules'::regclass)
          AND (pg_get_constraintdef(oid) LIKE '%''service''%'
            OR pg_get_constraintdef(oid) LIKE '%service_credential_days%'
            OR pg_get_constraintdef(oid) LIKE '%service_grants_expire%'
            OR pg_get_constraintdef(oid) LIKE '%service_agents%')
    LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', r.tbl, r.conname);
        n := n + 1;
    END LOOP;
    IF n <> 4 THEN
        RAISE EXCEPTION 'agent identity names: expected 4 checks to replace, found %', n;
    END IF;
END
$$;

-- An upgrade runs this as locksmith_owner, which FORCE RLS shows no rows with no org bound: as in 0103, FORCE is off
-- for these writes and back on after them, in this transaction.
ALTER TABLE agents NO FORCE ROW LEVEL SECURITY;
ALTER TABLE policy_settings NO FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp_access_rules NO FORCE ROW LEVEL SECURITY;

UPDATE agents SET kind = 'agent_identity' WHERE kind = 'service';
UPDATE policy_settings SET policy_key = 'agent_identity_grants_expire' WHERE policy_key = 'service_grants_expire';
UPDATE mcp_access_rules SET subject_kind = 'agent_identities' WHERE subject_kind = 'service_agents';

ALTER TABLE mcp_access_rules FORCE ROW LEVEL SECURITY;
ALTER TABLE policy_settings FORCE ROW LEVEL SECURITY;
ALTER TABLE agents FORCE ROW LEVEL SECURITY;

ALTER TABLE agents
    ALTER COLUMN kind SET DEFAULT 'agent_identity',
    ADD CONSTRAINT agents_kind CHECK (kind IN ('user', 'agent_identity', 'platform'));
ALTER TABLE orgs RENAME COLUMN service_credential_days TO agent_identity_credential_days;
ALTER TABLE mcp_servers RENAME COLUMN default_service_read TO default_agent_identity_read;
ALTER TABLE mcp_servers RENAME COLUMN default_service_write TO default_agent_identity_write;
ALTER TABLE mcp_servers RENAME COLUMN default_service_destructive TO default_agent_identity_destructive;
ALTER TABLE orgs ADD CONSTRAINT orgs_agent_identity_credential_days
    CHECK (agent_identity_credential_days IN (90, 180, 365, 730));
ALTER TABLE policy_settings ADD CONSTRAINT policy_settings_policy_key
    CHECK (policy_key IN ('protect_production', 'agent_identity_grants_expire'));
ALTER TABLE mcp_access_rules ADD CONSTRAINT mcp_access_rules_subject_kind
    CHECK (subject_kind IN ('everyone', 'user_agents', 'agent_identities', 'user', 'group', 'project', 'agent'));

-- 0118's function, reading the renamed column; otherwise unchanged.
CREATE OR REPLACE FUNCTION agent_new_secret(p_agent uuid, p_hash text, p_oauth_days integer) RETURNS uuid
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
        ends := now() + make_interval(days => (SELECT o.agent_identity_credential_days FROM orgs o WHERE o.id = a.org_id));
    END IF;
    INSERT INTO agent_credentials (org_id, agent_id, kind, secret_hash, expires_at, allowed_cidrs, created_by)
    VALUES (a.org_id, a.id, kind_to, p_hash, ends, cidrs, a.created_by)
    RETURNING id INTO made;
    RETURN made;
END
$$;

RESET ROLE;
