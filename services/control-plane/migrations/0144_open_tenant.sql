-- Opening a tenant transaction in one round trip. The API used to send four statements before a request's first query:
-- show the user their own membership, hide it again, bind the workspace, check that it is not deleted. Each one costs a
-- network round trip while a pooled connection is held.
--
-- `open_tenant(org, member)` does the same four steps in the same order, as the caller (SECURITY INVOKER), so row-level
-- security decides exactly as it did: `app.login_user` is set only while the membership is read, and `app.org_id` is
-- bound only for a member. With no `member` there is no membership to check. It answers 'ok', 'not_a_member' or
-- 'deleted'; the API rolls the transaction back on the last two. The settings are transaction-local.
SET LOCAL ROLE locksmith_owner;

CREATE FUNCTION open_tenant(p_org uuid, p_member uuid) RETURNS text
    LANGUAGE plpgsql VOLATILE SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    is_member boolean;
BEGIN
    IF p_member IS NOT NULL THEN
        PERFORM set_config('app.login_user', p_member::text, true);
        is_member := EXISTS (SELECT 1 FROM memberships m WHERE m.org_id = p_org AND m.user_id = p_member);
        PERFORM set_config('app.login_user', '', true);
        IF NOT is_member THEN
            RETURN 'not_a_member';
        END IF;
    END IF;
    PERFORM set_config('app.org_id', p_org::text, true);
    IF EXISTS (SELECT 1 FROM orgs o WHERE o.id = p_org AND o.deleted_at IS NOT NULL) THEN
        RETURN 'deleted';
    END IF;
    RETURN 'ok';
END
$$;
REVOKE ALL ON FUNCTION open_tenant(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION open_tenant(uuid, uuid) TO locksmith_app;

RESET ROLE;
