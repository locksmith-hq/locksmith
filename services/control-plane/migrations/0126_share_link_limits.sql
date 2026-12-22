-- Share links with an expiration and a view limit of the maker's choosing (owner request 2026-12-20).
--
-- * `expires_at` NULL: the link has no expiration. It still stops at its view limit and when it is revoked.
-- * `max_views` 1 to 999, or NULL: no view limit. It still stops when it expires and when it is revoked.
-- The link's page opens a share only while it has time and views left, so the policy that lets it count a view
-- reads both as "no limit" when NULL.
SET LOCAL ROLE locksmith_owner;

-- The two checks 0051 left unnamed are found by what they say (Postgres numbers unnamed checks itself).
DO $$
DECLARE
    r record;
    n int := 0;
BEGIN
    FOR r IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'secret_shares'::regclass AND contype = 'c'
          AND (pg_get_constraintdef(oid) LIKE '%max_views >= 1%'
            OR pg_get_constraintdef(oid) LIKE '%views >= 0%')
    LOOP
        EXECUTE format('ALTER TABLE secret_shares DROP CONSTRAINT %I', r.conname);
        n := n + 1;
    END LOOP;
    IF n <> 2 THEN
        RAISE EXCEPTION 'secret_shares: expected 2 view checks to replace, found %', n;
    END IF;
END
$$;

ALTER TABLE secret_shares
    ALTER COLUMN max_views DROP NOT NULL,
    ALTER COLUMN expires_at DROP NOT NULL,
    ADD CONSTRAINT secret_shares_max_views CHECK (max_views IS NULL OR max_views BETWEEN 1 AND 999),
    ADD CONSTRAINT secret_shares_views CHECK (views >= 0 AND (max_views IS NULL OR views <= max_views));

ALTER POLICY view_by_lookup ON secret_shares
    USING (
        lookup_hash = decode(NULLIF(current_setting('app.share_lookup', true), ''), 'hex')
        AND revoked_at IS NULL AND wrapped_dek IS NOT NULL
        AND (expires_at IS NULL OR expires_at > now())
        AND (max_views IS NULL OR views < max_views)
    );

RESET ROLE;
