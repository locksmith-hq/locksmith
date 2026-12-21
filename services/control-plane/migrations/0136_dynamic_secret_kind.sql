-- Dynamic secrets (roadmap docs/design/dynamic-secrets-technical.md, owner decisions DS-1..DS-7 and TD-1..TD-6,
-- 2026-12-21): a secret of kind `dynamic` names a credential that is made when it is used and removed after. It is a
-- row of `secrets` like any other, so grants, approvals, limits, restriction and deletion apply to it unchanged, and
-- it never has a stored value.
--
-- This build makes none: the kind exists so that every path that writes a value knows to refuse one. The triggers are
-- the last guard behind those checks: no version of a dynamic secret, and no secret with versions turned into one. They
-- raise check_violation.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE secrets DROP CONSTRAINT secrets_kind_check;
ALTER TABLE secrets ADD CONSTRAINT secrets_kind_check CHECK (kind IN ('standard', 'honey', 'dynamic'));
ALTER TABLE secrets DROP CONSTRAINT secrets_honey_template_chk;
ALTER TABLE secrets ADD CONSTRAINT secrets_honey_template_chk CHECK (
    (kind = 'honey' AND honey_template IN ('aws_access_key', 'github_pat', 'slack_token', 'generic_api_key'))
    OR (kind IN ('standard', 'dynamic') AND honey_template IS NULL AND disabled_at IS NULL)
);

CREATE FUNCTION refuse_dynamic_secret_version() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM secrets s
                WHERE s.org_id = NEW.org_id AND s.id = NEW.secret_id AND s.kind = 'dynamic') THEN
        RAISE EXCEPTION 'a dynamic secret has no stored value' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER refuse_dynamic_secret_version BEFORE INSERT ON secret_versions
    FOR EACH ROW EXECUTE FUNCTION refuse_dynamic_secret_version();

CREATE FUNCTION refuse_dynamic_kind_with_versions() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM secret_versions v WHERE v.org_id = NEW.org_id AND v.secret_id = NEW.id) THEN
        RAISE EXCEPTION 'a secret with a stored value cannot become dynamic' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER refuse_dynamic_kind_with_versions BEFORE UPDATE OF kind ON secrets
    FOR EACH ROW WHEN (NEW.kind = 'dynamic' AND OLD.kind <> 'dynamic')
    EXECUTE FUNCTION refuse_dynamic_kind_with_versions();

RESET ROLE;
