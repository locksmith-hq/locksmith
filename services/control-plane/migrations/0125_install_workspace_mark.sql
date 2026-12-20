-- Workspaces and accounts, after slice W4 (owner, 2026-12-20: remove the old per-user workspace kind completely, "not
-- in the UI, not in the DB and not in the source code"). Every workspace is one kind.
--
-- * A self-hosted install's workspace is marked (`orgs.is_install_workspace`) instead of found by skipping the
--   workspaces 0124 marked: the mark goes on the workspace `install_workspace()` answers today, `POST /v1/setup` sets
--   it on a new install's workspace, and only a self-hosted install reads it. 0124's marker column goes.
-- * The setup walkthrough's old per-user track becomes the `workspace` track. Where the user already has a `workspace`
--   row in that workspace, the old row is removed and kept in `deleted_rows` (0028).
--
-- The audit ledger is not rewritten: its rows are hash-chained, so events written before this keep their kind.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE orgs ADD COLUMN is_install_workspace boolean NOT NULL DEFAULT false;
CREATE UNIQUE INDEX orgs_one_install_workspace ON orgs (is_install_workspace) WHERE is_install_workspace;

-- The migration role has no tenant bound: lift FORCE for these statements and restore it in the same transaction, as
-- 0023 and 0121 do.
ALTER TABLE orgs NO FORCE ROW LEVEL SECURITY;
ALTER TABLE setup_progress NO FORCE ROW LEVEL SECURITY;
UPDATE orgs SET is_install_workspace = true WHERE id = install_workspace();
DELETE FROM setup_progress p
 WHERE p.track = 'personal'
   AND EXISTS (SELECT 1 FROM setup_progress w
                WHERE w.org_id = p.org_id AND w.user_id = p.user_id AND w.track = 'workspace');
UPDATE setup_progress SET track = 'workspace' WHERE track = 'personal';
ALTER TABLE setup_progress FORCE ROW LEVEL SECURITY;
ALTER TABLE orgs FORCE ROW LEVEL SECURITY;

ALTER TABLE setup_progress DROP CONSTRAINT setup_progress_track_check;
ALTER TABLE setup_progress ADD CONSTRAINT setup_progress_track_check
    CHECK (track IN ('workspace', 'member', 'viewer'));

-- The install's workspace: the one marked, while it is not deleted.
CREATE OR REPLACE FUNCTION install_workspace() RETURNS uuid
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    found uuid;
BEGIN
    PERFORM set_config('app.install_lookup', 'on', true);
    SELECT o.id INTO found FROM orgs o WHERE o.is_install_workspace AND o.deleted_at IS NULL;
    PERFORM set_config('app.install_lookup', '', true);
    RETURN found;
END
$$;

ALTER TABLE orgs DROP COLUMN legacy_personal;

RESET ROLE;
