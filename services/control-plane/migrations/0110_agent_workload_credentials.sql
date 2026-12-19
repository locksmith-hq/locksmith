-- Agent data model v2, slice V2c (roadmap docs/design/agent-data-model-v2.md, owner decisions DM-1..DM-6, 2026-12-19):
-- the other two ways in become agent credentials too.
--
-- * `workload`: a CI or cluster workload mapped to an agent by a trust policy (`workload_identities` with an agent,
--   0013). The credential names the trust and carries the claim conditions; the exchange reads them from here.
-- * `platform`: one agent of a trusted agent platform (`platform_agents`, 0064), by the platform's `subject`.
--
-- Expand only, like 0108: existing mappings and platform agents are backfilled, and triggers keep the credentials in
-- step with `workload_identities` and `platform_agents` (created, used, removed) until slice V7 moves the writers and
-- drops `workload_identities.agent_id` / `conditions` and `platform_agents`. Removing a trust policy revokes its
-- credential (kept, not deleted); a platform credential outlives its trust policy, as its platform agent does.
SET LOCAL ROLE locksmith_owner;

-- A credential keeps its row when its trust goes.
ALTER TABLE agent_credentials DROP CONSTRAINT agent_credentials_org_id_workload_identity_id_fkey;
ALTER TABLE agent_credentials ADD CONSTRAINT agent_credentials_org_id_workload_identity_id_fkey
    FOREIGN KEY (org_id, workload_identity_id) REFERENCES workload_identities (org_id, id)
    ON DELETE SET NULL (workload_identity_id);
CREATE INDEX agent_credentials_trust_idx ON agent_credentials (org_id, workload_identity_id)
    WHERE workload_identity_id IS NOT NULL;
-- One live credential per trust policy mapping.
CREATE UNIQUE INDEX agent_credentials_one_live_workload ON agent_credentials (workload_identity_id)
    WHERE revoked_at IS NULL AND kind = 'workload';

ALTER TABLE workload_identities NO FORCE ROW LEVEL SECURITY;
ALTER TABLE platform_agents NO FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_credentials NO FORCE ROW LEVEL SECURITY;
INSERT INTO agent_credentials (org_id, agent_id, kind, workload_identity_id, conditions, last_used_at, created_by,
                               created_at)
SELECT w.org_id, w.agent_id, 'workload', w.id, w.conditions, w.last_used_at, w.created_by, w.created_at
  FROM workload_identities w
 WHERE w.agent_id IS NOT NULL AND w.issuer_kind <> 'wag';
INSERT INTO agent_credentials (org_id, agent_id, kind, workload_identity_id, subject, last_used_at, created_at)
SELECT p.org_id, p.agent_id, 'platform', p.workload_identity_id, p.subject, p.last_seen_at, p.created_at
  FROM platform_agents p;
ALTER TABLE workload_identities FORCE ROW LEVEL SECURITY;
ALTER TABLE platform_agents FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_credentials FORCE ROW LEVEL SECURITY;

-- Until V7. Each runs as the caller, inside its org-bound transaction.
CREATE FUNCTION agent_credential_from_workload() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        UPDATE agent_credentials SET revoked_at = now()
         WHERE org_id = OLD.org_id AND workload_identity_id = OLD.id AND kind = 'workload' AND revoked_at IS NULL;
        RETURN OLD;
    END IF;
    IF NEW.agent_id IS NULL OR NEW.issuer_kind = 'wag' THEN
        RETURN NULL;
    END IF;
    IF TG_OP = 'INSERT' THEN
        INSERT INTO agent_credentials (org_id, agent_id, kind, workload_identity_id, conditions, created_by)
        VALUES (NEW.org_id, NEW.agent_id, 'workload', NEW.id, NEW.conditions, NEW.created_by);
    ELSE
        UPDATE agent_credentials SET last_used_at = NEW.last_used_at
         WHERE org_id = NEW.org_id AND workload_identity_id = NEW.id AND kind = 'workload' AND revoked_at IS NULL;
    END IF;
    RETURN NULL;
END
$$;
CREATE TRIGGER agent_credential_from_workload AFTER INSERT OR UPDATE OF last_used_at ON workload_identities
    FOR EACH ROW EXECUTE FUNCTION agent_credential_from_workload();
-- Before the delete, while the credential still names the policy.
CREATE TRIGGER agent_credential_revoke_workload BEFORE DELETE ON workload_identities
    FOR EACH ROW EXECUTE FUNCTION agent_credential_from_workload();

CREATE FUNCTION agent_credential_from_platform() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO agent_credentials (org_id, agent_id, kind, workload_identity_id, subject, last_used_at)
        VALUES (NEW.org_id, NEW.agent_id, 'platform', NEW.workload_identity_id, NEW.subject, NEW.last_seen_at);
    ELSE
        UPDATE agent_credentials SET last_used_at = NEW.last_seen_at
         WHERE org_id = NEW.org_id AND agent_id = NEW.agent_id AND kind = 'platform' AND revoked_at IS NULL;
    END IF;
    RETURN NULL;
END
$$;
CREATE TRIGGER agent_credential_from_platform AFTER INSERT OR UPDATE OF last_seen_at ON platform_agents
    FOR EACH ROW EXECUTE FUNCTION agent_credential_from_platform();

RESET ROLE;
