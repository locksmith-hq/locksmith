-- Workspaces and accounts, WA-3 (locksmith-roadmap docs/design/workspaces-and-accounts.md, decided 2026-12-20): a user
-- owns at most N workspaces they created (`LOCKSMITH_MAX_OWNED_WORKSPACES`, cloud 3); joining by invite never counts,
-- and neither does a workspace someone else created and later handed to them.
--
-- `orgs.created_by` is the user who created the workspace: set once, when it is created (`POST /v1/orgs`, or the
-- first workspace made at sign-up), and never changed afterwards (the trigger below). NULL for a workspace no user
-- created (a self-hosted install's workspace before its first owner, the dev header).
--
-- Backfill: a personal workspace was created by its user; any other workspace by its earliest owner, because
-- `POST /v1/orgs` adds the creator as owner in the same transaction. A workspace whose creator has since left keeps
-- its earliest remaining owner, which is the closest the existing rows can tell.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE orgs ADD COLUMN created_by uuid REFERENCES users (id);
CREATE INDEX orgs_created_by_idx ON orgs (created_by) WHERE created_by IS NOT NULL;

-- The migration role has no tenant bound: lift FORCE for these statements and restore it in the same transaction,
-- as 0023 and 0071 do.
ALTER TABLE orgs NO FORCE ROW LEVEL SECURITY;
ALTER TABLE users NO FORCE ROW LEVEL SECURITY;
ALTER TABLE memberships NO FORCE ROW LEVEL SECURITY;
UPDATE orgs o SET created_by = u.id FROM users u WHERE u.personal_org_id = o.id;
UPDATE orgs o SET created_by = m.user_id
  FROM (SELECT DISTINCT ON (org_id) org_id, user_id FROM memberships
         WHERE role = 'owner' ORDER BY org_id, created_at, id) m
 WHERE m.org_id = o.id AND o.created_by IS NULL;
ALTER TABLE memberships FORCE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
ALTER TABLE orgs FORCE ROW LEVEL SECURITY;

-- Who created a workspace is written once: an UPDATE may set it while it is NULL (the sign-up transaction creates the
-- workspace before the user row it names), never change it afterwards.
CREATE FUNCTION orgs_created_by_once() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.created_by IS NOT NULL AND NEW.created_by IS DISTINCT FROM OLD.created_by THEN
        RAISE EXCEPTION 'orgs.created_by cannot change' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER orgs_created_by_once BEFORE UPDATE OF created_by ON orgs
    FOR EACH ROW EXECUTE FUNCTION orgs_created_by_once();

RESET ROLE;
