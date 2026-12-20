-- Workspaces and accounts, WA-1 and WA-2 (locksmith-roadmap docs/design/workspaces-and-accounts.md, decided
-- 2026-12-20): a user is a sign-in, and their own records live outside every workspace. The owner chose a per-user
-- account log on 2026-12-20 ("Per-user account log") over keeping a hidden account workspace.
--
-- * `account_heads`, `account_events`: one tamper-evident chain per user, the same SHA-256 chain and canonical encoding
--   as a workspace's ledger (0008, crates/ls-audit), with the user's id where a workspace ledger has the workspace's.
--   It holds what happens to the account itself: sign-ins and sign-outs, email codes, sign-in methods added. Events
--   already written to a personal workspace's ledger stay there: nothing is moved or rewritten.
-- * `app.account_user` (a user id, transaction-local) opens exactly that user's account rows, as `app.login_user`
--   opens their memberships (0023). The control plane binds it only after the user's token is verified. Unset, it is
--   NULL and matches nothing.
-- * `users`, `user_identities`, `email_codes`, `proven_sign_ins` stop needing a workspace: they are reachable through
--   `app.account_user`, and a new row may name no workspace (`personal_org_id`, `org_id` NULL). Existing rows keep the
--   workspace they name; the workspace conditions of their policies stay until slice W4 drops `personal_org_id`.
-- * `users.last_org_id`: the workspace the user last opened, which a request that names none acts in.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE account_heads (
    user_id    uuid        PRIMARY KEY REFERENCES users (id),
    seq        bigint      NOT NULL DEFAULT 0 CHECK (seq >= 0),
    hash       bytea       NOT NULL DEFAULT '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea
                           CHECK (length(hash) = 32),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE account_events (
    user_id   uuid        NOT NULL REFERENCES users (id),
    seq       bigint      NOT NULL CHECK (seq >= 1),
    id        uuid        NOT NULL UNIQUE,
    at        timestamptz NOT NULL,
    kind      text        NOT NULL CHECK (kind ~ '^[a-z][a-z0-9_.]{0,63}$'),
    actor     text        NOT NULL CHECK (actor ~ '^[a-z]+:[a-z0-9_.-]{1,64}$'),
    target    text        CHECK (target ~ '^[a-z]+:[a-z0-9_.-]{1,64}$'),
    outcome   text        NOT NULL CHECK (outcome ~ '^[a-z][a-z0-9_.]{0,63}$'),
    attrs     jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(attrs) = 'object'),
    prev_hash bytea       NOT NULL CHECK (length(prev_hash) = 32),
    hash      bytea       NOT NULL CHECK (length(hash) = 32),
    PRIMARY KEY (user_id, seq)
);
CREATE INDEX account_events_user_at_idx ON account_events (user_id, at DESC);

ALTER TABLE account_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE account_heads FORCE ROW LEVEL SECURITY;
ALTER TABLE account_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE account_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON account_heads
    USING (user_id = NULLIF(current_setting('app.account_user', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.account_user', true), '')::uuid);
CREATE POLICY tenant_isolation ON account_events
    USING (user_id = NULLIF(current_setting('app.account_user', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.account_user', true), '')::uuid);
-- As the workspace ledger (0008): events are only added and read; a head is created and moved, never removed.
GRANT SELECT, INSERT ON account_events TO locksmith_app;
GRANT SELECT, INSERT ON account_heads TO locksmith_app;
GRANT UPDATE (seq, hash, updated_at) ON account_heads TO locksmith_app;

-- `users`: a new user may have no workspace of their own, and the user's own row is reachable and writable through
-- `app.account_user`. A sign-in (no account bound yet) may still create a row that names a personal workspace only
-- while that workspace is bound, as before. The app role cannot change `personal_org_id` (no UPDATE grant).
ALTER TABLE users ALTER COLUMN personal_org_id DROP NOT NULL;
ALTER TABLE users ADD COLUMN last_org_id uuid REFERENCES orgs (id);
GRANT UPDATE (last_org_id) ON users TO locksmith_app;
DROP POLICY tenant_isolation ON users;
CREATE POLICY tenant_isolation ON users
    USING (
        personal_org_id = current_org_id()
        OR id = NULLIF(current_setting('app.account_user', true), '')::uuid
        OR (issuer = NULLIF(current_setting('app.login_issuer', true), '')
            AND subject = NULLIF(current_setting('app.login_subject', true), ''))
        OR id IN (SELECT i.user_id FROM user_identities i
                  WHERE i.issuer = NULLIF(current_setting('app.login_issuer', true), '')
                    AND i.subject = NULLIF(current_setting('app.login_subject', true), ''))
        OR (email_verified
            AND lower(email) = NULLIF(current_setting('app.login_email', true), ''))
    )
    WITH CHECK (
        id = NULLIF(current_setting('app.account_user', true), '')::uuid
        OR ((personal_org_id IS NULL OR personal_org_id = current_org_id())
            AND ((issuer = NULLIF(current_setting('app.login_issuer', true), '')
                  AND subject = NULLIF(current_setting('app.login_subject', true), ''))
                 OR id IN (SELECT i.user_id FROM user_identities i
                           WHERE i.issuer = NULLIF(current_setting('app.login_issuer', true), '')
                             AND i.subject = NULLIF(current_setting('app.login_subject', true), ''))))
    );

-- `user_identities`: reachable by its own user's account, and a new identity may name no workspace.
ALTER TABLE user_identities ALTER COLUMN org_id DROP NOT NULL;
DROP POLICY tenant_isolation ON user_identities;
CREATE POLICY tenant_isolation ON user_identities
    USING (
        org_id = current_org_id()
        OR user_id = NULLIF(current_setting('app.account_user', true), '')::uuid
        OR (issuer = NULLIF(current_setting('app.login_issuer', true), '')
            AND subject = NULLIF(current_setting('app.login_subject', true), ''))
    )
    WITH CHECK (
        user_id = NULLIF(current_setting('app.account_user', true), '')::uuid
        OR ((org_id IS NULL OR org_id = current_org_id())
            AND issuer = NULLIF(current_setting('app.login_issuer', true), '')
            AND subject = NULLIF(current_setting('app.login_subject', true), ''))
    );

-- Email codes and proven sign-ins belong to the user's account; new rows name no workspace.
ALTER TABLE email_codes ALTER COLUMN org_id DROP NOT NULL;
DROP POLICY tenant_isolation ON email_codes;
CREATE POLICY tenant_isolation ON email_codes
    USING (
        org_id = current_org_id()
        OR user_id = NULLIF(current_setting('app.account_user', true), '')::uuid
    )
    WITH CHECK (
        org_id = current_org_id()
        OR user_id = NULLIF(current_setting('app.account_user', true), '')::uuid
    );
CREATE INDEX email_codes_account_idx ON email_codes (user_id, sent_at DESC);

ALTER TABLE proven_sign_ins ALTER COLUMN org_id DROP NOT NULL;
DROP POLICY tenant_isolation ON proven_sign_ins;
CREATE POLICY tenant_isolation ON proven_sign_ins
    USING (
        org_id = current_org_id()
        OR user_id = NULLIF(current_setting('app.account_user', true), '')::uuid
    )
    WITH CHECK (
        org_id = current_org_id()
        OR user_id = NULLIF(current_setting('app.account_user', true), '')::uuid
    );

-- A deleted account row (an email code, a proven sign-in or an identity with no workspace) is kept like any other
-- (0028): `deleted_rows` now files it under its user when it names no workspace. Only the trigger writes, as before.
ALTER TABLE deleted_rows
    ALTER COLUMN org_id DROP NOT NULL,
    ADD COLUMN user_id uuid REFERENCES users (id),
    ADD CONSTRAINT deleted_rows_owner CHECK (org_id IS NOT NULL OR user_id IS NOT NULL);
CREATE INDEX deleted_rows_account_idx ON deleted_rows (user_id, table_name, deleted_at) WHERE user_id IS NOT NULL;
DROP POLICY tenant_isolation ON deleted_rows;
CREATE POLICY tenant_isolation ON deleted_rows
    USING (
        org_id = current_org_id()
        OR user_id = NULLIF(current_setting('app.account_user', true), '')::uuid
    )
    WITH CHECK (
        org_id = current_org_id()
        OR user_id = NULLIF(current_setting('app.account_user', true), '')::uuid
    );

CREATE OR REPLACE FUNCTION keep_deleted_row() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    old_row jsonb := to_jsonb(OLD);
    org uuid := (old_row->>'org_id')::uuid;
BEGIN
    INSERT INTO deleted_rows (org_id, user_id, project_id, table_name, row)
    VALUES (
        org,
        CASE WHEN org IS NULL THEN (old_row->>'user_id')::uuid END,
        kept_row_project(TG_TABLE_NAME, old_row),
        TG_TABLE_NAME,
        old_row
    );
    RETURN OLD;
END
$$;
REVOKE ALL ON FUNCTION keep_deleted_row() FROM PUBLIC;

RESET ROLE;
