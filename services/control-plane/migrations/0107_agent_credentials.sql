-- Agent data model v2, slice V2a (roadmap docs/design/agent-data-model-v2.md, owner decisions DM-1..DM-6, 2026-12-19).
--
-- `agent_credentials` says how an agent proves who it is, one row per way in, instead of one hash on `agents`. A
-- credential never holds a secret, only its hash (`secret_hash`) or, in later slices, a pointer to trust (a workload
-- trust and its claim conditions, a platform's subject, a key's thumbprint). Public id `acr_`.
--
-- * `kind`: `secret` (a service agent's enrollment secret), `oauth` (an MCP client's sign-in; the refresh token's
--   hash), `workload`, `platform`, `public_key` (filled by later slices).
-- * `expires_at`: the sign-in length. For `oauth` it is today's `agents.signed_in_until`.
-- * `last_used_at`: the last token minted with it, written at most once a minute.
-- * `revoked_at`: a replaced or reset credential is revoked, not deleted, so the ledger can name it.
--
-- This slice expands only: the rows are backfilled, a trigger on `agents` keeps the live `secret` / `oauth` credential
-- in step with `enrollment_hash` and `signed_in_until` (so every writer of those, this build or a paid one, stays
-- correct), and the token mint reads the credential. Slice V7 drops the two `agents` columns and the trigger.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE agent_credentials (
    id                   uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id            text        NOT NULL DEFAULT new_public_id('acr') CHECK (public_id ~ '^acr_[A-Za-z0-9]{14}$'),
    org_id               uuid        NOT NULL REFERENCES orgs (id),
    agent_id             uuid        NOT NULL,
    kind                 text        NOT NULL CHECK (kind IN ('secret', 'oauth', 'workload', 'platform', 'public_key')),
    -- Argon2id hash, for `secret` and `oauth` only.
    secret_hash          text        CHECK ((kind IN ('secret', 'oauth')) = (secret_hash IS NOT NULL)),
    -- For `workload` and `platform`: the trusted issuer.
    workload_identity_id uuid,
    -- For `platform` (the platform's `sub`) and `public_key` (a thumbprint or a SPIFFE ID).
    subject              text        CHECK (subject IS NULL OR btrim(subject) <> ''),
    -- For `workload`: the claim conditions.
    conditions           jsonb,
    -- Optional IP allow-list, checked at token mint (slice V2b).
    allowed_cidrs        cidr[],
    expires_at           timestamptz,
    last_used_at         timestamptz,
    reminded_at          timestamptz,
    revoked_at           timestamptz,
    revoked_by           uuid,
    created_by           uuid,
    created_at           timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, workload_identity_id) REFERENCES workload_identities (org_id, id)
);
CREATE UNIQUE INDEX agent_credentials_public_id_key ON agent_credentials (public_id);
CREATE INDEX agent_credentials_agent_idx ON agent_credentials (org_id, agent_id);
-- One live enrollment secret or sign-in per agent: the one a presented `lse_` secret is checked against.
CREATE UNIQUE INDEX agent_credentials_one_live_secret ON agent_credentials (agent_id)
    WHERE revoked_at IS NULL AND kind IN ('secret', 'oauth');

ALTER TABLE agent_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON agent_credentials
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON agent_credentials TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON agent_credentials
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER register_public_id AFTER INSERT ON agent_credentials
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

-- Existing agents' secrets and sign-ins. A platform agent's hash is never presented (it signs in by grant), so it
-- gets no `secret` credential; slice V2c gives it its `platform` one. An upgrade runs this as locksmith_owner, which
-- FORCE RLS shows no rows with no org bound: as in 0079, FORCE is off for these writes and back on after them.
ALTER TABLE agents NO FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_credentials NO FORCE ROW LEVEL SECURITY;
INSERT INTO agent_credentials (org_id, agent_id, kind, secret_hash, expires_at, reminded_at, last_used_at,
                               created_by, created_at)
SELECT a.org_id, a.id,
       CASE WHEN a.kind = 'user' OR a.signed_in_until IS NOT NULL THEN 'oauth' ELSE 'secret' END,
       a.enrollment_hash, a.signed_in_until, a.sign_in_reminded_at, a.last_used_at, a.created_by, a.updated_at
  FROM agents a
 WHERE a.kind <> 'platform';
ALTER TABLE agents FORCE ROW LEVEL SECURITY;
ALTER TABLE agent_credentials FORCE ROW LEVEL SECURITY;

-- Until V7: a new hash on `agents` revokes the live credential and starts a new one; a new sign-in length moves the
-- live one's end. Runs as the caller, inside its org-bound transaction.
CREATE FUNCTION agent_credential_from_agent() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    IF NEW.kind = 'platform' THEN
        RETURN NULL;
    END IF;
    IF TG_OP = 'INSERT' OR NEW.enrollment_hash IS DISTINCT FROM OLD.enrollment_hash THEN
        UPDATE agent_credentials SET revoked_at = now()
         WHERE org_id = NEW.org_id AND agent_id = NEW.id AND kind IN ('secret', 'oauth') AND revoked_at IS NULL;
        INSERT INTO agent_credentials (org_id, agent_id, kind, secret_hash, expires_at, created_by)
        VALUES (NEW.org_id, NEW.id,
                CASE WHEN NEW.kind = 'user' OR NEW.signed_in_until IS NOT NULL THEN 'oauth' ELSE 'secret' END,
                NEW.enrollment_hash, NEW.signed_in_until, NEW.created_by);
    ELSE
        UPDATE agent_credentials
           SET expires_at = NEW.signed_in_until,
               reminded_at = NEW.sign_in_reminded_at,
               kind = CASE WHEN NEW.signed_in_until IS NOT NULL THEN 'oauth' ELSE kind END
         WHERE org_id = NEW.org_id AND agent_id = NEW.id AND kind IN ('secret', 'oauth') AND revoked_at IS NULL;
    END IF;
    RETURN NULL;
END
$$;
CREATE TRIGGER agent_credential_from_agent
    AFTER INSERT OR UPDATE OF enrollment_hash, signed_in_until, sign_in_reminded_at ON agents
    FOR EACH ROW EXECUTE FUNCTION agent_credential_from_agent();

RESET ROLE;
