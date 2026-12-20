-- Workspaces and accounts, WA-2 (locksmith-roadmap docs/design/workspaces-and-accounts.md, decided 2026-12-20): one
-- kind of workspace. Sign-up makes the user's first workspace only when they did not arrive by invite or by single
-- sign-on; someone who was invited joins that workspace and gets none of their own until they create one.
--
-- `invites` is policed per workspace, so a sign-in, which has no workspace bound, cannot see whether its verified
-- email has an open invite anywhere. `has_open_invite(email)` answers exactly that one boolean. The control plane asks
-- it only with the verified email of the identity signing in. The owner-only policy it relies on matches only while
-- `app.invite_lookup` is set, which the function does for its own query and clears again (as 0090 does).
SET LOCAL ROLE locksmith_owner;

CREATE POLICY invite_lookup ON invites FOR SELECT TO locksmith_owner
    USING (current_setting('app.invite_lookup', true) = 'on');

CREATE FUNCTION has_open_invite(address text) RETURNS boolean
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    found boolean;
BEGIN
    IF address IS NULL OR btrim(address) = '' THEN
        RETURN false;
    END IF;
    PERFORM set_config('app.invite_lookup', 'on', true);
    SELECT EXISTS (
        SELECT 1 FROM invites i JOIN orgs o ON o.id = i.org_id
         WHERE i.email = lower(btrim(address))
           AND i.accepted_at IS NULL AND i.revoked_at IS NULL AND i.expires_at > now()
           AND o.deleted_at IS NULL
    ) INTO found;
    PERFORM set_config('app.invite_lookup', '', true);
    RETURN found;
END
$$;
REVOKE ALL ON FUNCTION has_open_invite(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION has_open_invite(text) TO locksmith_app;

RESET ROLE;
