-- Password reset links on a self-hosted install with the bundled sign-in (self-host trial 2, finding 4). A link is a
-- one-time bearer token (only its SHA-256 is kept, as for invites) that lets one user choose a new password. An owner
-- or admin makes one for a member from User Management (`made_by`), or the user asks for one by email when the server
-- sends email (`made_by` NULL). Tenanted by the install's workspace. A link is spent once (`used_at`); a newer link for
-- the same user ends the older ones (`expires_at` set to now).
SET LOCAL ROLE locksmith_owner;

CREATE TABLE password_resets (
    id         uuid        PRIMARY KEY DEFAULT uuidv7(),
    org_id     uuid        NOT NULL REFERENCES orgs (id),
    user_id    uuid        NOT NULL REFERENCES users (id),
    made_by    uuid        REFERENCES users (id),
    token_hash bytea       NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at    timestamptz,
    CHECK (made_by IS NULL OR made_by <> user_id)
);
CREATE INDEX password_resets_user_idx ON password_resets (org_id, user_id, created_at DESC);

ALTER TABLE password_resets ENABLE ROW LEVEL SECURITY;
ALTER TABLE password_resets FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON password_resets
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT ON password_resets TO locksmith_app;
GRANT UPDATE (expires_at, used_at) ON password_resets TO locksmith_app;

CREATE TRIGGER keep_deleted_row BEFORE DELETE ON password_resets
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

RESET ROLE;
