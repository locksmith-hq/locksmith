-- Suspending an account: whoever runs the service closes it to its user, and opens it again.
--
-- While `users.suspended_at` is set, everything that acts for the user is refused: their sign-ins, their API keys, the
-- agents they connected and the apps they authorized (`src/account_suspension.rs`). Nothing is removed: their
-- memberships, agents and keys are as they were once it is lifted. A workspace of theirs is stopped by a hold of its
-- own (`src/holds.rs`), so its other members are not shut out with them.
--
-- A suspended account may be deleted too. Its user cannot sign in to undo that, so `erasures_due()` (0190) no longer
-- names them for the email that says a week is left to do so.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE users ADD COLUMN suspended_at timestamptz;
GRANT UPDATE (suspended_at) ON users TO locksmith_app;

CREATE OR REPLACE FUNCTION erasures_due() RETURNS TABLE (what text, id uuid)
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    PERFORM set_config('app.erasure_lookup', 'on', true);
    RETURN QUERY
        SELECT 'workspace', o.id FROM orgs o WHERE o.erase_after <= now() AND o.erased_at IS NULL
        UNION ALL
        SELECT 'account', u.id FROM users u WHERE u.erase_after <= now() AND u.erased_at IS NULL
        UNION ALL
        SELECT 'reminder', u.id FROM users u
         WHERE u.erase_after > now() AND u.erase_after <= now() + interval '7 days'
           AND u.erased_at IS NULL AND u.erase_reminded_at IS NULL AND u.suspended_at IS NULL;
    PERFORM set_config('app.erasure_lookup', '', true);
END
$$;

RESET ROLE;
