-- Secret sharing in every project, and revoking drops the link's key (owner request 2026-12-06).
--
-- * A pasted value may now belong to a project (`project_id` set, no environment or secret), so a link made on a
--   project's Secret sharing page is listed there. A saved secret's share still names all three.
-- * Revoking a share clears `wrapped_dek`: the data key sealed to the link is gone, so even someone holding the link
--   and a copy of the row cannot open it. A pasted value's share then keeps only ciphertext nobody can open.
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
          AND (pg_get_constraintdef(oid) LIKE '%(secret_id IS NULL) = (project_id IS NULL)%'
            OR pg_get_constraintdef(oid) LIKE '%(version = 1) AND (wrapped_dek IS NOT NULL)%')
    LOOP
        EXECUTE format('ALTER TABLE secret_shares DROP CONSTRAINT %I', r.conname);
        n := n + 1;
    END LOOP;
    IF n <> 2 THEN
        RAISE EXCEPTION 'secret_shares: expected 2 checks to replace, found %', n;
    END IF;
END
$$;

ALTER TABLE secret_shares
    ADD CONSTRAINT secret_shares_saved_names_all
        CHECK ((secret_id IS NULL) = (environment_id IS NULL) AND (secret_id IS NULL OR project_id IS NOT NULL)),
    ADD CONSTRAINT secret_shares_pasted_version
        CHECK (secret_id IS NOT NULL OR version = 1),
    -- A pasted value has its key from the start, until it is revoked.
    ADD CONSTRAINT secret_shares_pasted_key
        CHECK (secret_id IS NOT NULL OR wrapped_dek IS NOT NULL OR revoked_at IS NOT NULL),
    -- A revoked share holds no key.
    ADD CONSTRAINT secret_shares_revoked_no_key
        CHECK (revoked_at IS NULL OR wrapped_dek IS NULL) NOT VALID,
    ADD CONSTRAINT secret_shares_project_fk
        FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id) ON DELETE CASCADE;

-- Shares revoked before this migration drop their key now (every org's: row security is lifted for this one update).
ALTER TABLE secret_shares NO FORCE ROW LEVEL SECURITY;
UPDATE secret_shares SET wrapped_dek = NULL WHERE revoked_at IS NOT NULL AND wrapped_dek IS NOT NULL;
ALTER TABLE secret_shares FORCE ROW LEVEL SECURITY;
ALTER TABLE secret_shares VALIDATE CONSTRAINT secret_shares_revoked_no_key;

CREATE INDEX secret_shares_project_idx ON secret_shares (org_id, project_id, created_at DESC)
    WHERE project_id IS NOT NULL;

RESET ROLE;
