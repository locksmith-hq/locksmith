-- A connection shared with other projects of the workspace (plan easier-integrations.md, slice S2): one GitHub
-- organisation or one cloud account is connected once and used by the syncs of every project it is shared with.
--
-- The connection stays in its home project (`integration_connections.project_id`): its sign-in names that project's
-- secret or typed-in token, and only that project's managers change or remove it. A row here lets the syncs of
-- `project_id` use it too. Sharing takes a manager of both projects (the API checks it); a project that still has
-- syncs on the connection cannot be taken off the list. Deleting either the connection or the project drops the row
-- (and `deleted_rows` keeps the copy). A row is never changed, only added or deleted.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE integration_connection_projects (
    org_id        uuid        NOT NULL REFERENCES orgs (id),
    connection_id uuid        NOT NULL,
    project_id    uuid        NOT NULL,
    created_by    uuid,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, connection_id, project_id),
    FOREIGN KEY (org_id, connection_id) REFERENCES integration_connections (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id) ON DELETE CASCADE
);
CREATE INDEX integration_connection_projects_project_idx ON integration_connection_projects (org_id, project_id);

ALTER TABLE integration_connection_projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE integration_connection_projects FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON integration_connection_projects
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, DELETE ON integration_connection_projects TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON integration_connection_projects
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
