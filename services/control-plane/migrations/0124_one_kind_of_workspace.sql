-- Workspaces and accounts, slice W4 (locksmith-roadmap docs/design/workspaces-and-accounts.md): no trace of the old
-- per-user workspace kind is left (owner, 2026-12-20: "not in the UI, not in the DB and not in the source code").
-- Every workspace is one kind.
--
-- * `users.last_org_id` takes the old per-user workspace where it has none, so a user lands where they did.
-- * A self-hosted install's workspace is now marked (`orgs.is_install_workspace`) instead of found by skipping every
--   user's own workspace: the mark goes on the workspace `install_workspace()` answers today, and `POST /v1/setup`
--   sets it on a new install's workspace. Only a self-hosted install reads it.
-- * The `users` row policy and the first-identity trigger name no workspace, and `users.personal_org_id` goes.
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
ALTER TABLE users NO FORCE ROW LEVEL SECURITY;
ALTER TABLE setup_progress NO FORCE ROW LEVEL SECURITY;
UPDATE orgs SET is_install_workspace = true
 WHERE id = (SELECT o.id FROM orgs o
              WHERE o.deleted_at IS NULL
                AND NOT EXISTS (SELECT 1 FROM users u WHERE u.personal_org_id = o.id)
              ORDER BY o.created_at, o.id
              LIMIT 1);
UPDATE users SET last_org_id = personal_org_id WHERE last_org_id IS NULL AND personal_org_id IS NOT NULL;
DELETE FROM setup_progress p
 WHERE p.track = 'personal'
   AND EXISTS (SELECT 1 FROM setup_progress w
                WHERE w.org_id = p.org_id AND w.user_id = p.user_id AND w.track = 'workspace');
UPDATE setup_progress SET track = 'workspace' WHERE track = 'personal';
ALTER TABLE setup_progress FORCE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
ALTER TABLE orgs FORCE ROW LEVEL SECURITY;

ALTER TABLE setup_progress DROP CONSTRAINT setup_progress_track_check;
ALTER TABLE setup_progress ADD CONSTRAINT setup_progress_track_check
    CHECK (track IN ('workspace', 'member', 'viewer'));

DROP POLICY tenant_isolation ON users;
CREATE POLICY tenant_isolation ON users
    USING (
        id = NULLIF(current_setting('app.account_user', true), '')::uuid
        OR (issuer = NULLIF(current_setting('app.login_issuer', true), '')
            AND subject = NULLIF(current_setting('app.login_subject', true), ''))
        OR id IN (SELECT i.user_id FROM user_identities i
                  WHERE i.issuer = NULLIF(current_setting('app.login_issuer', true), '')
                    AND i.subject = NULLIF(current_setting('app.login_subject', true), ''))
        OR (email_verified
            AND lower(email) = NULLIF(current_setting('app.login_email', true), ''))
    )
    WITH CHECK (
        id = NULLIF(current_setting('app.account_user', true), '')::uuid
        OR (issuer = NULLIF(current_setting('app.login_issuer', true), '')
            AND subject = NULLIF(current_setting('app.login_subject', true), ''))
        OR id IN (SELECT i.user_id FROM user_identities i
                  WHERE i.issuer = NULLIF(current_setting('app.login_issuer', true), '')
                    AND i.subject = NULLIF(current_setting('app.login_subject', true), ''))
    );

-- A new user's first identity belongs to their account (0122), not to a workspace.
CREATE OR REPLACE FUNCTION users_first_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO user_identities (user_id, org_id, issuer, subject, email, email_verified, created_at)
    VALUES (NEW.id, NULL, NEW.issuer, NEW.subject, NEW.email, NEW.email_verified, NEW.created_at);
    RETURN NULL;
END;
$$;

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

ALTER TABLE users DROP COLUMN personal_org_id;

RESET ROLE;
