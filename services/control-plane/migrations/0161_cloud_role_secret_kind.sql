-- Cloud roles (roadmap docs/design/keyless-cloud-access.md, KC-1 and KC-2, approved by the owner 2026-12-23): a secret of
-- kind `cloud_role` stands for a role in a customer's cloud account that the gateway assumes with its own identity. It
-- is a row of `secrets` like any other, so grants, limits, approvals, restriction and deletion apply to it unchanged,
-- and there is nothing to store: its public id is the external id the role must require.
--
-- The triggers are the last guard behind the API's checks, as for a dynamic secret (migration 0136): no version of a
-- cloud role, and no secret turned into one or out of one. They raise check_violation.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE secrets DROP CONSTRAINT secrets_kind_check;
ALTER TABLE secrets ADD CONSTRAINT secrets_kind_check
    CHECK (kind IN ('standard', 'honey', 'dynamic', 'cloud_role'));
ALTER TABLE secrets DROP CONSTRAINT secrets_honey_template_chk;
ALTER TABLE secrets ADD CONSTRAINT secrets_honey_template_chk CHECK (
    (kind = 'honey' AND honey_template IN ('aws_access_key', 'github_pat', 'slack_token', 'generic_api_key'))
    OR (kind IN ('standard', 'dynamic', 'cloud_role') AND honey_template IS NULL AND disabled_at IS NULL)
);

CREATE OR REPLACE FUNCTION refuse_dynamic_secret_version() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM secrets s
                WHERE s.org_id = NEW.org_id AND s.id = NEW.secret_id AND s.kind IN ('dynamic', 'cloud_role')) THEN
        RAISE EXCEPTION 'a dynamic secret or a cloud role has no stored value' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;

CREATE FUNCTION refuse_cloud_role_kind_change() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    RAISE EXCEPTION 'a cloud role is one from the start and stays one' USING ERRCODE = 'check_violation';
END $$;
CREATE TRIGGER refuse_cloud_role_kind_change BEFORE UPDATE OF kind ON secrets
    FOR EACH ROW WHEN (NEW.kind <> OLD.kind AND 'cloud_role' IN (NEW.kind, OLD.kind))
    EXECUTE FUNCTION refuse_cloud_role_kind_change();

RESET ROLE;
