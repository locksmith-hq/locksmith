-- Agent data model v2, slice V2b (roadmap docs/design/agent-data-model-v2.md, owner decisions DM-1..DM-6, 2026-12-19):
-- the three limits on an agent credential that the standards review asked for (its item B).
--
-- * Idle sign-out: `orgs.agent_idle_days` (14, 30, 60 or 90; NULL: off; 30 by default). An MCP client's sign-in
--   (`oauth` credential) that minted no token for that long is signed out; its person signs it in again.
-- * An end for service secrets: `orgs.service_credential_days` (90, 180, 365 or 730; 365 by default). A `secret`
--   credential ends that long after it was made; rotating the secret ("renew") starts a new one. Until now these
--   never ended. Secrets made before this migration end `service_credential_days` from now.
-- * IP allow-list: `agent_credentials.allowed_cidrs`, checked at token mint (already a column since 0108). Rotation
--   keeps it.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE orgs
    ADD COLUMN agent_idle_days         integer DEFAULT 30 CHECK (agent_idle_days IN (14, 30, 60, 90)),
    ADD COLUMN service_credential_days integer NOT NULL DEFAULT 365 CHECK (service_credential_days IN (90, 180, 365, 730));

ALTER TABLE orgs NO FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_credentials NO FORCE ROW LEVEL SECURITY;
UPDATE agent_credentials cr
   SET expires_at = now() + make_interval(days => o.service_credential_days)
  FROM orgs o
 WHERE o.id = cr.org_id AND cr.kind = 'secret' AND cr.revoked_at IS NULL AND cr.expires_at IS NULL;
ALTER TABLE orgs FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_credentials FORCE ROW LEVEL SECURITY;

-- 0108's trigger, now giving a new `secret` credential its end and carrying the allow-list over a rotation. A sign-in
-- length change moves only an `oauth` credential's end.
CREATE OR REPLACE FUNCTION agent_credential_from_agent() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    new_kind text;
    cidrs    cidr[];
BEGIN
    IF NEW.kind = 'platform' THEN
        RETURN NULL;
    END IF;
    IF TG_OP = 'INSERT' OR NEW.enrollment_hash IS DISTINCT FROM OLD.enrollment_hash THEN
        new_kind := CASE WHEN NEW.kind = 'user' OR NEW.signed_in_until IS NOT NULL THEN 'oauth' ELSE 'secret' END;
        UPDATE agent_credentials SET revoked_at = now()
         WHERE org_id = NEW.org_id AND agent_id = NEW.id AND kind IN ('secret', 'oauth') AND revoked_at IS NULL
        RETURNING allowed_cidrs INTO cidrs;
        INSERT INTO agent_credentials (org_id, agent_id, kind, secret_hash, expires_at, allowed_cidrs, created_by)
        VALUES (NEW.org_id, NEW.id, new_kind, NEW.enrollment_hash,
                CASE WHEN new_kind = 'oauth' THEN NEW.signed_in_until
                     ELSE now() + make_interval(days => (SELECT o.service_credential_days FROM orgs o WHERE o.id = NEW.org_id))
                END,
                cidrs, NEW.created_by);
    ELSIF NEW.signed_in_until IS NOT NULL THEN
        UPDATE agent_credentials
           SET expires_at = NEW.signed_in_until, reminded_at = NEW.sign_in_reminded_at, kind = 'oauth'
         WHERE org_id = NEW.org_id AND agent_id = NEW.id AND kind IN ('secret', 'oauth') AND revoked_at IS NULL;
    END IF;
    RETURN NULL;
END
$$;

RESET ROLE;
