-- Replacing the agent signing key re-encrypts every authenticator secret that was sealed under the old one
-- (`src/authenticator.rs`, `reseal_all`). `authenticators` is policed per user, so the server cannot see who has one:
-- `authenticator_owners(after, max)` answers with user ids only, a page at a time, in order. The secrets stay behind
-- the per-user policy. The owner-only policy it relies on matches only while `app.reseal_lookup` is set, which the
-- function does for its own query and clears again (as 0123 does).
SET LOCAL ROLE locksmith_owner;

CREATE POLICY reseal_lookup ON authenticators FOR SELECT TO locksmith_owner
    USING (current_setting('app.reseal_lookup', true) = 'on');

CREATE FUNCTION authenticator_owners(p_after uuid, p_max integer) RETURNS uuid[]
    LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    found uuid[];
BEGIN
    PERFORM set_config('app.reseal_lookup', 'on', true);
    SELECT coalesce(array_agg(o.user_id ORDER BY o.user_id), '{}') INTO found FROM (
        SELECT a.user_id FROM authenticators a
         WHERE a.removed_at IS NULL AND a.user_id > p_after
         ORDER BY a.user_id LIMIT p_max
    ) o;
    PERFORM set_config('app.reseal_lookup', '', true);
    RETURN found;
END
$$;
REVOKE ALL ON FUNCTION authenticator_owners(uuid, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION authenticator_owners(uuid, integer) TO locksmith_app;

RESET ROLE;
