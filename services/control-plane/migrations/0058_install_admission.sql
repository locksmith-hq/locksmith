-- Self-hosted installs with one workspace (self-host-docker.md S5, decisions SH-4 and SH-5).
--
-- With `LOCKSMITH_INSTALL=single` the API asks two questions before any org is bound: has anyone signed in yet
-- (no: only the one-time setup link may create the first user), and which org is the install's workspace (the one
-- that is nobody's personal org). Two SECURITY DEFINER functions answer exactly those, returning a boolean and an
-- id. The owner-only policies they rely on match only while `app.install_lookup` is set, which the functions do
-- for their own query and clear again; `locksmith_app` cannot read either table through them.
SET LOCAL ROLE locksmith_owner;

CREATE POLICY install_lookup ON users FOR SELECT TO locksmith_owner
    USING (current_setting('app.install_lookup', true) = 'on');
CREATE POLICY install_lookup ON orgs FOR SELECT TO locksmith_owner
    USING (current_setting('app.install_lookup', true) = 'on');

CREATE FUNCTION install_has_users() RETURNS boolean
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    found boolean;
BEGIN
    PERFORM set_config('app.install_lookup', 'on', true);
    SELECT EXISTS (SELECT 1 FROM users) INTO found;
    PERFORM set_config('app.install_lookup', '', true);
    RETURN found;
END
$$;
REVOKE ALL ON FUNCTION install_has_users() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION install_has_users() TO locksmith_app;

-- The install's workspace: the oldest org that is not deleted and is no user's personal org.
CREATE FUNCTION install_workspace() RETURNS uuid
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    found uuid;
BEGIN
    PERFORM set_config('app.install_lookup', 'on', true);
    SELECT o.id INTO found FROM orgs o
        WHERE o.deleted_at IS NULL
          AND NOT EXISTS (SELECT 1 FROM users u WHERE u.personal_org_id = o.id)
        ORDER BY o.created_at, o.id
        LIMIT 1;
    PERFORM set_config('app.install_lookup', '', true);
    RETURN found;
END
$$;
REVOKE ALL ON FUNCTION install_workspace() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION install_workspace() TO locksmith_app;

RESET ROLE;
