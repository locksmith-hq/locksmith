-- Workspaces and accounts, slice W4 (locksmith-roadmap docs/design/workspaces-and-accounts.md): `users.personal_org_id`
-- goes. Since WA-2 every workspace is one kind, and nothing reads the column any more except the leftovers below.
--
-- * A user who never opened a workspace explicitly keeps acting in their old personal one by default: `last_org_id`
--   takes its value where it has none.
-- * A self-hosted install's workspace (`install_workspace()`, 0058) is the oldest workspace that was nobody's personal
--   one. Installs made before WA-2 have such personal workspaces, so the mark moves to `orgs.legacy_personal`, which
--   only that function reads. No row is deleted (0028): the marker keeps what the column said.
-- * The `users` row policy loses its personal-workspace clause, and a user's first identity names no workspace.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE orgs ADD COLUMN legacy_personal boolean NOT NULL DEFAULT false;

-- The migration role has no tenant bound: lift FORCE for these statements and restore it in the same transaction, as
-- 0023 and 0121 do.
ALTER TABLE orgs NO FORCE ROW LEVEL SECURITY;
ALTER TABLE users NO FORCE ROW LEVEL SECURITY;
UPDATE orgs o SET legacy_personal = true FROM users u WHERE u.personal_org_id = o.id;
UPDATE users SET last_org_id = personal_org_id WHERE last_org_id IS NULL AND personal_org_id IS NOT NULL;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
ALTER TABLE orgs FORCE ROW LEVEL SECURITY;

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

-- The install's workspace: the oldest org that is not deleted and was no user's personal org.
CREATE OR REPLACE FUNCTION install_workspace() RETURNS uuid
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    found uuid;
BEGIN
    PERFORM set_config('app.install_lookup', 'on', true);
    SELECT o.id INTO found FROM orgs o
        WHERE o.deleted_at IS NULL AND NOT o.legacy_personal
        ORDER BY o.created_at, o.id
        LIMIT 1;
    PERFORM set_config('app.install_lookup', '', true);
    RETURN found;
END
$$;

ALTER TABLE users DROP COLUMN personal_org_id;

RESET ROLE;
