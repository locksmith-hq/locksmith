-- What a server does when one of its tools changes (owner, 2026-12-24). Three changes count: the description, the input
-- schema when the change can break or refuse a call that worked, and the server's hints. Each holds an agent's calls
-- until someone reviews the tool again, or lets them run; `hold` is the default for all three. Exceptions say it for
-- some users, groups, projects or agents: the most specific one wins, and at one level a hold wins.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE mcp_servers
    ADD COLUMN on_description_change text NOT NULL DEFAULT 'hold' CHECK (on_description_change IN ('hold', 'run')),
    ADD COLUMN on_schema_change      text NOT NULL DEFAULT 'hold' CHECK (on_schema_change IN ('hold', 'run')),
    ADD COLUMN on_hints_change       text NOT NULL DEFAULT 'hold' CHECK (on_hints_change IN ('hold', 'run'));

-- `changed_at` stays when the description last changed. `input_schema` is the schema without its texts, or
-- `{"$sha256": ...}` when it is too large to keep. The `previous_` columns are what the last review saw.
ALTER TABLE mcp_server_tools
    ADD COLUMN input_schema              jsonb CHECK (length(input_schema::text) <= 65536),
    ADD COLUMN previous_input_schema     jsonb,
    ADD COLUMN schema_changed_at         timestamptz,
    ADD COLUMN previous_read_only_hint   boolean,
    ADD COLUMN previous_destructive_hint boolean,
    ADD COLUMN hints_changed_at          timestamptz;

CREATE TABLE mcp_change_exceptions (
    id             uuid        PRIMARY KEY DEFAULT uuidv7(),
    org_id         uuid        NOT NULL REFERENCES orgs (id),
    server_id      uuid        NOT NULL,
    subject_kind   text        NOT NULL CHECK (subject_kind IN
                       ('user_agents', 'agent_identities', 'user', 'group', 'project', 'agent')),
    user_id        uuid,
    group_id       uuid,
    project_id     uuid,
    agent_id       uuid,
    on_description text        NOT NULL CHECK (on_description IN ('hold', 'run')),
    on_schema      text        NOT NULL CHECK (on_schema IN ('hold', 'run')),
    on_hints       text        NOT NULL CHECK (on_hints IN ('hold', 'run')),
    created_at     timestamptz NOT NULL DEFAULT now(),
    CHECK ((user_id IS NOT NULL) = (subject_kind = 'user')),
    CHECK ((group_id IS NOT NULL) = (subject_kind = 'group')),
    CHECK ((project_id IS NOT NULL) = (subject_kind = 'project')),
    CHECK ((agent_id IS NOT NULL) = (subject_kind = 'agent')),
    -- One exception per subject.
    UNIQUE NULLS NOT DISTINCT (org_id, server_id, subject_kind, user_id, group_id, project_id, agent_id),
    FOREIGN KEY (org_id, server_id) REFERENCES mcp_servers (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, user_id) REFERENCES memberships (org_id, user_id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, group_id) REFERENCES groups (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id) ON DELETE CASCADE
);

ALTER TABLE mcp_change_exceptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_change_exceptions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mcp_change_exceptions
    USING (org_id = current_org_id()) WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, DELETE ON mcp_change_exceptions TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON mcp_change_exceptions
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

RESET ROLE;
