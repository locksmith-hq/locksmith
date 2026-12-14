-- Invite users by search (owner, 2026-12-13: "search users ... as you type with username or email").
--
-- An owner or admin inviting to the bound org may find, by name or email, the users they already share another
-- workspace with: those users' emails are already theirs to see in that workspace's user list. Nobody else is ever
-- listed, so the search never reveals who has an account. `users` and `memberships` are policed per org, so a
-- SECURITY DEFINER function answers exactly this question. The owner-only policies it relies on match only while
-- `app.invite_lookup` is set, which the function does for its own query and clears again; `locksmith_app` cannot read
-- either table through them.
SET LOCAL ROLE locksmith_owner;

CREATE POLICY invite_lookup ON users FOR SELECT TO locksmith_owner
    USING (current_setting('app.invite_lookup', true) = 'on');
CREATE POLICY invite_lookup ON memberships FOR SELECT TO locksmith_owner
    USING (current_setting('app.invite_lookup', true) = 'on');
CREATE POLICY invite_lookup ON orgs FOR SELECT TO locksmith_owner
    USING (current_setting('app.invite_lookup', true) = 'on');

-- Up to `lim` (at most 20) users `caller` shares a workspace with, who are not in the bound org, whose email or name
-- contains `q` (any case; an empty `q` lists them all). Empty unless `caller` is an owner or admin of the bound org.
CREATE FUNCTION invite_candidates(caller uuid, q text, lim integer)
    RETURNS TABLE (email text, display_name text)
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    org uuid := current_org_id();
    needle text := lower(btrim(coalesce(q, '')));
BEGIN
    IF org IS NULL OR caller IS NULL THEN
        RETURN;
    END IF;
    PERFORM set_config('app.invite_lookup', 'on', true);
    IF NOT EXISTS (
        SELECT 1 FROM memberships m
        WHERE m.org_id = org AND m.user_id = caller AND m.role IN ('owner', 'admin')
    ) THEN
        PERFORM set_config('app.invite_lookup', '', true);
        RETURN;
    END IF;
    RETURN QUERY
        SELECT lower(u.email), u.display_name
        FROM users u
        WHERE u.email IS NOT NULL
          AND u.id <> caller
          AND NOT EXISTS (SELECT 1 FROM memberships x WHERE x.org_id = org AND x.user_id = u.id)
          AND EXISTS (
              SELECT 1
              FROM memberships mine
              JOIN memberships theirs ON theirs.org_id = mine.org_id
              JOIN orgs o ON o.id = mine.org_id
              WHERE mine.user_id = caller
                AND theirs.user_id = u.id
                AND mine.org_id <> org
                AND o.deleted_at IS NULL
          )
          AND (needle = ''
               OR strpos(lower(u.email), needle) > 0
               OR strpos(lower(coalesce(u.display_name, '')), needle) > 0)
        ORDER BY lower(coalesce(u.display_name, u.email)), lower(u.email)
        LIMIT least(greatest(coalesce(lim, 10), 0), 20);
    PERFORM set_config('app.invite_lookup', '', true);
END
$$;
REVOKE ALL ON FUNCTION invite_candidates(uuid, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION invite_candidates(uuid, text, integer) TO locksmith_app;

RESET ROLE;
