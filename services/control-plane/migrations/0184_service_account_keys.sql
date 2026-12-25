-- API keys of service accounts, and what an account may do in the management API (locksmith-roadmap
-- docs/design/api-keys.md).
--
-- * `service_accounts.access`: the level the account has in each area (`src/authz/key_access.rs`), `{}` for none. It
--   covers every project, or the ones in `service_account_projects` when `all_projects` is false. `production` lets it
--   change what production protects, and `manage_agents` lets it make agent identities and give access. Everything the
--   account signs in with has this access.
-- * `api_keys` belongs to a user or to a service account, never both. An account's key has no access of its own.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE service_accounts
    ADD COLUMN access       jsonb   NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(access) = 'object'),
    ADD COLUMN all_projects boolean NOT NULL DEFAULT false,
    ADD COLUMN production   boolean NOT NULL DEFAULT false,
    ADD COLUMN manage_agents boolean NOT NULL DEFAULT false;
GRANT UPDATE (access, all_projects, production, manage_agents) ON service_accounts TO locksmith_app;

CREATE TABLE service_account_projects (
    org_id             uuid NOT NULL,
    service_account_id uuid NOT NULL,
    project_id         uuid NOT NULL,
    PRIMARY KEY (org_id, service_account_id, project_id),
    FOREIGN KEY (org_id, service_account_id) REFERENCES service_accounts (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id) ON DELETE CASCADE
);
CREATE INDEX service_account_projects_project_idx ON service_account_projects (org_id, project_id);

ALTER TABLE service_account_projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE service_account_projects FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON service_account_projects
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, DELETE ON service_account_projects TO locksmith_app;

-- Nothing is deleted for real (0028).
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON service_account_projects
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

ALTER TABLE api_keys
    ALTER COLUMN user_id DROP NOT NULL,
    ADD COLUMN service_account_id uuid,
    ADD CONSTRAINT api_keys_one_owner CHECK (num_nonnulls(user_id, service_account_id) = 1),
    ADD CONSTRAINT api_keys_service_account_fk FOREIGN KEY (org_id, service_account_id)
        REFERENCES service_accounts (org_id, id) ON DELETE CASCADE;
CREATE INDEX api_keys_service_account_idx ON api_keys (org_id, service_account_id) WHERE service_account_id IS NOT NULL;

-- An account's change can wait for a user's approval, and it can restore a version. No foreign key: the row goes on
-- saying who asked when the account is deleted.
ALTER TABLE secret_changes
    ADD COLUMN requested_by_account uuid,
    ADD CONSTRAINT secret_changes_one_asker CHECK (num_nonnulls(requested_by, requested_by_account) <= 1);
ALTER TABLE version_restores
    ADD COLUMN requested_by_account uuid,
    ADD CONSTRAINT version_restores_one_asker CHECK (num_nonnulls(requested_by, requested_by_account) <= 1);

-- A grant an account gave is judged like a user's when its environment becomes production. No foreign key: a deleted
-- account manages nothing, so its grants there end.
ALTER TABLE agent_grants
    ADD COLUMN created_by_account uuid,
    ADD CONSTRAINT agent_grants_one_giver CHECK (num_nonnulls(created_by, created_by_account) <= 1);
GRANT UPDATE (created_by_account) ON agent_grants TO locksmith_app;

RESET ROLE;
