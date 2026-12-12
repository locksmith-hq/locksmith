-- MCP servers and who may use their tools (design: MCP gateway access model).
--
-- An admin connects an MCP server once for the org (`mcp_servers`): from the catalog or as a custom URL. The
-- gateway holds its credential: `secret_id` names a secret of the vault that only the gateway opens, and agents
-- never receive it. Agents reach the server at the gateway's `/mcp/upstream/{slug}`.
--
-- `mcp_server_tools` is the record of the tools the server offered, kept by the gateway as it lists them, with the
-- risk an admin gave each tool (`unreviewed` until someone looks).
--
-- `mcp_access_rules` say who may use which tools. A rule has one subject (everyone, all user agents, all service
-- agents, one person's agents, a group's, a project's, or one agent), a tool selector (all tools, every reviewed
-- tool up to a risk, or named tools) and an effect (allow, approve, deny). With no rule an agent sees nothing.
-- The control plane resolves them (`src/mcp_access.rs`): a deny always wins, otherwise the most specific subject
-- level decides.
--
-- The old `mcp` kind of `gateway_binding_defs` moves here: each row becomes a custom server that still asks for
-- a relay grant on its secret (`require_secret_grant`), and its `default` and `tools` become rules for everyone.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE mcp_servers (
    id                   uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id            text        NOT NULL DEFAULT new_public_id('mcs') CHECK (public_id ~ '^mcs_[A-Za-z0-9]{14}$'),
    org_id               uuid        NOT NULL REFERENCES orgs (id),
    slug                 text        NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    display_name         text        NOT NULL CHECK (btrim(display_name) <> '' AND length(display_name) <= 100),
    source               text        NOT NULL CHECK (source IN ('catalog', 'custom')),
    catalog_key          text        CHECK (catalog_key ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    url                  text        NOT NULL CHECK (url ~ '^https?://' AND length(url) <= 2048),
    auth                 text        NOT NULL CHECK (auth IN ('none', 'secret_header')),
    -- Null for `none`, and for `secret_header` once its secret was deleted: the gateway then serves nothing.
    secret_id            uuid,
    secret_version       integer     CHECK (secret_version >= 1),
    header               text        CHECK (header ~ '^[A-Za-z0-9-]{1,64}$'),
    template             text        CHECK (length(template) <= 512),
    -- Set on servers moved from the old bindings: an agent also needs a relay grant on the secret.
    require_secret_grant boolean     NOT NULL DEFAULT false,
    enabled              boolean     NOT NULL DEFAULT true,
    -- The most a project admin may give their own project on this server: no tools, reviewed read-only tools,
    -- tools up to write, or every tool.
    project_grant_max    text        NOT NULL DEFAULT 'read'
                                     CHECK (project_grant_max IN ('none', 'read', 'write', 'destructive')),
    -- The group that runs this server day to day: reviews its tools, writes its rules, answers its requests. Set
    -- by the paid build (Enterprise); every build honours it.
    steward_group_id     uuid,
    -- A custom server's logo, shown beside its name: a PNG, JPEG or WebP data URL like a project's picture (0049),
    -- 64 KB of image at most. No SVG. A catalog server's logo comes with the console, so it holds none.
    icon                 text        CHECK (
                                         icon IS NULL
                                         OR (length(icon) <= 90000
                                             AND icon ~ '^data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$')
                                     ),
    created_by           uuid,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now(),
    CHECK ((source = 'catalog') = (catalog_key IS NOT NULL)),
    CHECK (icon IS NULL OR source = 'custom'),
    CHECK (auth <> 'none' OR (secret_id IS NULL AND header IS NULL AND template IS NULL AND NOT require_secret_grant)),
    CHECK (auth <> 'secret_header' OR (header IS NOT NULL AND template IS NOT NULL AND secret_version IS NOT NULL)),
    FOREIGN KEY (org_id, secret_id) REFERENCES secrets (org_id, id) ON DELETE SET NULL (secret_id),
    FOREIGN KEY (org_id, steward_group_id) REFERENCES groups (org_id, id) ON DELETE SET NULL (steward_group_id),
    UNIQUE (org_id, id),
    UNIQUE (org_id, slug)
);
CREATE UNIQUE INDEX mcp_servers_public_id_key ON mcp_servers (public_id);
-- One purpose per secret: a secret is the credential of at most one server.
CREATE UNIQUE INDEX mcp_servers_secret ON mcp_servers (org_id, secret_id) WHERE secret_id IS NOT NULL;

CREATE TABLE mcp_server_tools (
    id                 uuid        PRIMARY KEY DEFAULT uuidv7(),
    org_id             uuid        NOT NULL REFERENCES orgs (id),
    server_id          uuid        NOT NULL,
    name               text        NOT NULL CHECK (name ~ '^[A-Za-z0-9_.-]{1,128}$'),
    title              text        CHECK (length(title) <= 200),
    -- A digest of the description the server gave, to notice when a tool changes; never the text itself.
    description_sha256 text        CHECK (description_sha256 ~ '^[0-9a-f]{64}$'),
    read_only_hint     boolean,
    destructive_hint   boolean,
    risk               text        NOT NULL DEFAULT 'unreviewed'
                                   CHECK (risk IN ('unreviewed', 'read', 'write', 'destructive')),
    reviewed_by        uuid,
    reviewed_at        timestamptz,
    first_seen         timestamptz NOT NULL DEFAULT now(),
    last_seen          timestamptz NOT NULL DEFAULT now(),
    changed_at         timestamptz,
    FOREIGN KEY (org_id, server_id) REFERENCES mcp_servers (org_id, id) ON DELETE CASCADE,
    UNIQUE (org_id, server_id, name)
);

CREATE TABLE mcp_access_rules (
    id           uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id    text        NOT NULL DEFAULT new_public_id('mcr') CHECK (public_id ~ '^mcr_[A-Za-z0-9]{14}$'),
    org_id       uuid        NOT NULL REFERENCES orgs (id),
    server_id    uuid        NOT NULL,
    subject_kind text        NOT NULL CHECK (subject_kind IN
                     ('everyone', 'user_agents', 'service_agents', 'user', 'group', 'project', 'agent')),
    user_id      uuid,
    group_id     uuid,
    project_id   uuid,
    agent_id     uuid,
    tools        text        NOT NULL CHECK (tools IN ('all', 'risk', 'named')),
    risk_max     text        CHECK (risk_max IN ('read', 'write', 'destructive')),
    tool_names   text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(tool_names) <= 200),
    effect       text        NOT NULL CHECK (effect IN ('allow', 'approve', 'deny')),
    expires_at   timestamptz,
    reason       text        NOT NULL DEFAULT '' CHECK (length(reason) <= 500),
    -- Written by a project admin, so held to the server's `project_grant_max` as it is when the rule is read.
    capped       boolean     NOT NULL DEFAULT false,
    created_by   uuid,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CHECK ((user_id IS NOT NULL) = (subject_kind = 'user')),
    CHECK ((group_id IS NOT NULL) = (subject_kind = 'group')),
    CHECK ((project_id IS NOT NULL) = (subject_kind = 'project')),
    CHECK ((agent_id IS NOT NULL) = (subject_kind = 'agent')),
    CHECK ((risk_max IS NOT NULL) = (tools = 'risk')),
    CHECK ((cardinality(tool_names) > 0) = (tools = 'named')),
    FOREIGN KEY (org_id, server_id) REFERENCES mcp_servers (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, user_id) REFERENCES memberships (org_id, user_id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, group_id) REFERENCES groups (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX mcp_access_rules_public_id_key ON mcp_access_rules (public_id);
CREATE INDEX mcp_access_rules_server_idx ON mcp_access_rules (org_id, server_id);
CREATE INDEX mcp_access_rules_agent_idx ON mcp_access_rules (org_id, agent_id) WHERE agent_id IS NOT NULL;

-- A member's ask for a new server or for access, and its answer. Written by the paid build (Enterprise); the open
-- build lists nothing from it. An approved access request names the rule it wrote.
CREATE TABLE mcp_requests (
    id            uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id     text        NOT NULL DEFAULT new_public_id('mrq') CHECK (public_id ~ '^mrq_[A-Za-z0-9]{14}$'),
    org_id        uuid        NOT NULL REFERENCES orgs (id),
    kind          text        NOT NULL CHECK (kind IN ('server', 'access')),
    requested_by  uuid        NOT NULL,
    -- `server`: what to connect. Never a credential: an admin picks that on approval.
    catalog_key   text        CHECK (catalog_key ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    url           text        CHECK (url ~ '^https://' AND length(url) <= 2048),
    display_name  text        CHECK (btrim(display_name) <> '' AND length(display_name) <= 100),
    -- `access`: the rule asked for, in a rule's own columns.
    server_id     uuid,
    subject_kind  text        CHECK (subject_kind IN ('user', 'group', 'project', 'agent')),
    user_id       uuid,
    group_id      uuid,
    project_id    uuid,
    agent_id      uuid,
    tools         text        CHECK (tools IN ('all', 'risk', 'named')),
    risk_max      text        CHECK (risk_max IN ('read', 'write', 'destructive')),
    tool_names    text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(tool_names) <= 200),
    effect        text        CHECK (effect IN ('allow', 'approve')),
    wanted_until  timestamptz,
    reason        text        NOT NULL DEFAULT '' CHECK (length(reason) <= 500),
    state         text        NOT NULL DEFAULT 'open'
                              CHECK (state IN ('open', 'approved', 'denied', 'withdrawn', 'expired')),
    decided_by    uuid,
    decided_at    timestamptz,
    decision_note text        NOT NULL DEFAULT '' CHECK (length(decision_note) <= 500),
    rule_id       uuid,
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL DEFAULT now() + interval '30 days',
    CHECK (kind <> 'server' OR (server_id IS NULL AND subject_kind IS NULL AND tools IS NULL AND effect IS NULL
                                AND (catalog_key IS NOT NULL OR url IS NOT NULL))),
    CHECK (kind <> 'access' OR (server_id IS NOT NULL AND subject_kind IS NOT NULL AND tools IS NOT NULL
                                AND effect IS NOT NULL AND catalog_key IS NULL AND url IS NULL)),
    CHECK ((user_id IS NOT NULL) = (subject_kind IS NOT DISTINCT FROM 'user')),
    CHECK ((group_id IS NOT NULL) = (subject_kind IS NOT DISTINCT FROM 'group')),
    CHECK ((project_id IS NOT NULL) = (subject_kind IS NOT DISTINCT FROM 'project')),
    CHECK ((agent_id IS NOT NULL) = (subject_kind IS NOT DISTINCT FROM 'agent')),
    CHECK ((risk_max IS NOT NULL) = (tools IS NOT DISTINCT FROM 'risk')),
    CHECK ((cardinality(tool_names) > 0) = (tools IS NOT DISTINCT FROM 'named')),
    CHECK ((state = 'open') = (decided_at IS NULL)),
    -- Nobody decides their own request.
    CHECK (decided_by IS DISTINCT FROM requested_by),
    FOREIGN KEY (org_id, requested_by) REFERENCES memberships (org_id, user_id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, server_id) REFERENCES mcp_servers (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, user_id) REFERENCES memberships (org_id, user_id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, group_id) REFERENCES groups (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, project_id) REFERENCES projects (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX mcp_requests_public_id_key ON mcp_requests (public_id);
CREATE INDEX mcp_requests_open_idx ON mcp_requests (org_id, state, created_at);

ALTER TABLE mcp_servers ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_servers FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mcp_servers
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp_servers TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON mcp_servers
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER register_public_id AFTER INSERT ON mcp_servers
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

ALTER TABLE mcp_server_tools ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_server_tools FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mcp_server_tools
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp_server_tools TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON mcp_server_tools
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

ALTER TABLE mcp_access_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_access_rules FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mcp_access_rules
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, DELETE ON mcp_access_rules TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON mcp_access_rules
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER register_public_id AFTER INSERT ON mcp_access_rules
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

ALTER TABLE mcp_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mcp_requests
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp_requests TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON mcp_requests
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER register_public_id AFTER INSERT ON mcp_requests
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

-- Move the old `mcp` bindings. FORCE'd tables show the owner nothing with no org bound: lift it while the rows
-- move (as 0057 does).
ALTER TABLE gateway_binding_defs NO FORCE ROW LEVEL SECURITY;
ALTER TABLE secrets NO FORCE ROW LEVEL SECURITY;
ALTER TABLE deleted_rows NO FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp_servers NO FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp_access_rules NO FORCE ROW LEVEL SECURITY;

INSERT INTO mcp_servers (org_id, slug, display_name, source, url, auth, secret_id, secret_version, header,
                         template, require_secret_grant, created_by, created_at, updated_at)
SELECT d.org_id, d.name, d.name, 'custom', d.spec ->> 'url', 'secret_header', s.id,
       COALESCE((d.spec ->> 'version')::integer, 1), d.spec ->> 'header', d.spec ->> 'template', true,
       d.created_by, d.created_at, d.updated_at
  FROM gateway_binding_defs d
  LEFT JOIN secrets s ON s.org_id = d.org_id AND s.id = (d.spec ->> 'secret_id')::uuid
 WHERE d.kind = 'mcp';

-- The old default (`hide` when absent): allow and hold become rules for all tools; hide and deny need none.
INSERT INTO mcp_access_rules (org_id, server_id, subject_kind, tools, effect, reason, created_by)
SELECT m.org_id, m.id, 'everyone', 'all',
       CASE d.spec ->> 'default' WHEN 'allow' THEN 'allow' ELSE 'approve' END,
       'Moved from the MCP binding''s default.', d.created_by
  FROM gateway_binding_defs d
  JOIN mcp_servers m ON m.org_id = d.org_id AND m.slug = d.name
 WHERE d.kind = 'mcp' AND d.spec ->> 'default' IN ('allow', 'hold');

-- The old per-tool table: one rule per effect, at most 200 names each. Hide and deny become a deny, which
-- always wins, as the old table always beat the default.
INSERT INTO mcp_access_rules (org_id, server_id, subject_kind, tools, tool_names, effect, reason, created_by)
SELECT org_id, server_id, 'everyone', 'named', array_agg(tool ORDER BY tool), effect,
       'Moved from the MCP binding''s tool table.', created_by
  FROM (SELECT org_id, server_id, created_by, tool, effect,
               (row_number() OVER (PARTITION BY server_id, effect ORDER BY tool) - 1) / 200 AS chunk
          FROM (SELECT m.org_id, m.id AS server_id, d.created_by, t.tool,
                       CASE t.decision WHEN 'allow' THEN 'allow' WHEN 'hold' THEN 'approve' ELSE 'deny' END AS effect
                  FROM gateway_binding_defs d
                  JOIN mcp_servers m ON m.org_id = d.org_id AND m.slug = d.name
                  CROSS JOIN LATERAL jsonb_each_text(COALESCE(d.spec -> 'tools', '{}'::jsonb)) AS t (tool, decision)
                 WHERE d.kind = 'mcp') y) x
 GROUP BY org_id, server_id, created_by, effect, chunk;

DELETE FROM gateway_binding_defs WHERE kind = 'mcp';

ALTER TABLE gateway_binding_defs FORCE ROW LEVEL SECURITY;
ALTER TABLE secrets FORCE ROW LEVEL SECURITY;
ALTER TABLE deleted_rows FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp_servers FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp_access_rules FORCE ROW LEVEL SECURITY;

-- New MCP servers are made here, not as bindings.
ALTER TABLE gateway_binding_defs DROP CONSTRAINT gateway_binding_defs_kind_check;
ALTER TABLE gateway_binding_defs ADD CONSTRAINT gateway_binding_defs_kind_check CHECK (kind IN ('http', 'git', 'aws'));

-- Stewards and access requests for MCP servers are Enterprise only, apart from the approvals Team has for secrets.
UPDATE plans SET features = array_append(features, 'mcp_approvals')
 WHERE id = 'enterprise' AND NOT ('mcp_approvals' = ANY(features));

RESET ROLE;
