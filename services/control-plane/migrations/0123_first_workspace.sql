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

-- A hub client is revoked for the person, not for one workspace. Before WA-2 every hub call ran in the personal
-- workspace, so its one `mcp_clients` row carried the revoke. Now a call runs in whichever workspace the person last
-- named, so a revoke made in one workspace must hold in all of them. `hub_client_revoked_at(client, principal)` gives
-- the latest revoke of that client for that person in any workspace (NULL if none), under the same owner-only lookup
-- pattern as above.
CREATE POLICY hub_revoke_lookup ON mcp_clients FOR SELECT TO locksmith_owner
    USING (current_setting('app.hub_revoke_lookup', true) = 'on');

CREATE FUNCTION hub_client_revoked_at(client text, who text) RETURNS timestamptz
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    latest timestamptz;
BEGIN
    PERFORM set_config('app.hub_revoke_lookup', 'on', true);
    SELECT max(revoked_at) FROM mcp_clients
     WHERE layer = 'hub' AND client_id = client AND principal = who
      INTO latest;
    PERFORM set_config('app.hub_revoke_lookup', '', true);
    RETURN latest;
END
$$;
REVOKE ALL ON FUNCTION hub_client_revoked_at(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION hub_client_revoked_at(text, text) TO locksmith_app;

RESET ROLE;
