-- One reminder for an invite that is about to end. Only the hash of an invite's token is kept, so the reminder cannot
-- repeat the first link: it carries a token of its own, whose hash is `reminder_hash`. Both open the same invite until
-- it is used, taken back or over. `reminded_at` is set once, before the email goes, so no invite is reminded twice.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE invites ADD COLUMN reminder_hash bytea UNIQUE CHECK (octet_length(reminder_hash) = 32);
ALTER TABLE invites ADD COLUMN reminded_at timestamptz;
GRANT UPDATE (reminder_hash, reminded_at) ON invites TO locksmith_app;

-- Every policy about a presented link compares `token_hash` with `app.invite_hash`. This gives the `token_hash` of the
-- invite a presented hash is the reminder of, and any other hash back as it came: it tells a caller nothing they could
-- not learn by presenting the link. It reads under the owner-only policy of migration 0123.
CREATE FUNCTION invite_hash_of(presented bytea) RETURNS bytea
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    original bytea;
BEGIN
    PERFORM set_config('app.invite_lookup', 'on', true);
    SELECT token_hash FROM invites WHERE reminder_hash = presented INTO original;
    PERFORM set_config('app.invite_lookup', '', true);
    RETURN coalesce(original, presented);
END
$$;
REVOKE ALL ON FUNCTION invite_hash_of(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION invite_hash_of(bytea) TO locksmith_app;

RESET ROLE;
