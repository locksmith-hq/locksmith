-- Which version of the terms of service each user accepted, and when (Locksmith Cloud; `crate::terms`).
--
-- An install with terms of its own names their current version (`LOCKSMITH_TERMS_VERSION`); the console asks a
-- user who has not accepted it, and `POST /v1/me/terms` writes the version and the time here. Both are null until
-- the user accepts any version, and on an install without terms they stay null. Accepting a newer version
-- replaces the older one; the record of when is the row's, kept as long as the user is.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE users
    ADD COLUMN terms_version text CHECK (
        terms_version IS NULL OR (char_length(terms_version) BETWEEN 1 AND 64 AND terms_version ~ '^[A-Za-z0-9._-]+$')
    ),
    ADD COLUMN terms_accepted_at timestamptz,
    ADD CONSTRAINT users_terms_both CHECK ((terms_version IS NULL) = (terms_accepted_at IS NULL));

-- Writes still follow `tenant_isolation`: a user updates only their own row, signed in as it.
GRANT UPDATE (terms_version, terms_accepted_at) ON users TO locksmith_app;

RESET ROLE;
