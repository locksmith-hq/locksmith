-- A connection's token typed in the connect dialog (plan easier-integrations.md, slice S1): the browser seals it to
-- the seal key of an environment of the connection's project, as it seals a secret's value (t7), and this table keeps
-- what it sealed. The API never holds the token: it stores the ciphertext and the sealed data key. A secret sign-in
-- field of a connection names a row here (`{"credential_ref": ...}`) instead of a project secret, so the token is not
-- a secret of an environment: no agent can be granted it, no sync pushes it, and only the gateway opens it, as
-- version 1 of the row's id, when it signs in for the connection.
--
-- A token no connection names is never opened: the gateway's read serves it only to a connection that names it, or to
-- the check that runs in the minute before a connection is saved. Such tokens (a connect that failed, a token since
-- replaced) are deleted the next time the project's connections change (`deleted_rows` keeps the copy).
--
-- `id` is made in the browser (a fresh 16 bytes), because the seal binds it before the API sees anything; a row is
-- never changed (typing a new token makes a new row; the app role has no UPDATE), so it needs no `keep_changed_row`
-- trigger (migration 0105): `deleted_rows` alone brings one back.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE integration_credentials (
    id             uuid        PRIMARY KEY,
    org_id         uuid        NOT NULL REFERENCES orgs (id),
    project_id     uuid        NOT NULL,
    -- The environment whose seal key the token was sealed to.
    environment_id uuid        NOT NULL,
    ciphertext     bytea       NOT NULL,
    wrapped_dek    bytea       NOT NULL,
    -- `seal:<environment_seal_keys.id>`, as a sealed secret version's.
    key_id         text        NOT NULL CHECK (key_id ~ '^seal:[0-9a-f-]{36}$'),
    created_by     uuid,
    created_at     timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id) ON DELETE CASCADE,
    -- An environment of the same project. Its seal key is the only way to open the token, so the environment is not
    -- deleted from under a connection: the API refuses while a connection names a token sealed to it, and drops the
    -- tokens no connection names first (a project's deletion drops its tokens before its environments).
    FOREIGN KEY (org_id, project_id, environment_id) REFERENCES environments (org_id, project_id, id)
);
CREATE INDEX integration_credentials_project_idx ON integration_credentials (org_id, project_id);

ALTER TABLE integration_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE integration_credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON integration_credentials
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, DELETE ON integration_credentials TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON integration_credentials
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
