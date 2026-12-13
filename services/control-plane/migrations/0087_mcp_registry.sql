-- Smith MCP's directory, second source (owner decision CV-8, roadmap verified-connections-and-mcp-directory.md):
-- the remote servers of the official MCP Registry (registry.modelcontextprotocol.io), mirrored by the API once a
-- day ([`mcp_registry`]). The console lists them after Locksmith's curated catalog, labelled "From the MCP
-- Registry".
--
-- * One row per registry server name, latest version only, kept only when it has an `https` streamable HTTP
--   endpoint. It is for everyone, like the plan catalog (0042) and announcements (0054), so it has no org and its
--   policy is not by org; only the mirror writes it.
-- * `key` is what the API and console name a row by: a hash of the registry name, so no uuid leaves the API.
-- * `icon` is the registry icon, fetched once by the API from a public address, checked (PNG, JPEG or WebP by its
--   bytes, 64 KB at most) and served by the API as a data URL, so the console never loads a third party's URL.
--   SVG icons are not kept.
-- * Nothing is deleted for real (0028): the table has no org for `keep_deleted_row`, so a server that leaves the
--   registry gets `removed_at` and the row stays. The app role has no DELETE.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE mcp_registry_servers (
    key            text        PRIMARY KEY CHECK (key ~ '^[0-9a-f]{24}$'),
    name           text        NOT NULL UNIQUE CHECK (name ~ '^[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}$'),
    title          text        NOT NULL CHECK (title <> '' AND char_length(title) <= 100),
    description    text        NOT NULL DEFAULT '' CHECK (char_length(description) <= 300),
    version        text        NOT NULL CHECK (char_length(version) <= 64),
    url            text        NOT NULL CHECK (url ~ '^https://[^\s{}]+$' AND length(url) <= 2048),
    website_url    text        CHECK (website_url ~ '^https://[^\s]+$' AND length(website_url) <= 2048),
    repository_url text        CHECK (repository_url ~ '^https://[^\s]+$' AND length(repository_url) <= 2048),
    -- The header the server asks for, when it asks for one: its name, whether it holds a secret, and its hint.
    header         text        CHECK (header ~ '^[A-Za-z0-9-]{1,64}$'),
    header_secret  boolean     NOT NULL DEFAULT false,
    header_hint    text        CHECK (char_length(header_hint) <= 300),
    icon_src       text        CHECK (icon_src ~ '^https://[^\s]+$' AND length(icon_src) <= 2048),
    icon           bytea       CHECK (length(icon) <= 65536),
    icon_type      text        CHECK (icon_type IN ('image/png', 'image/jpeg', 'image/webp')),
    -- When the mirror last tried to fetch the icon: missing icons are tried oldest try first, a batch per run.
    icon_tried_at  timestamptz,
    registry_updated_at timestamptz,
    mirrored_at    timestamptz NOT NULL DEFAULT now(),
    removed_at     timestamptz,
    CHECK ((icon IS NULL) = (icon_type IS NULL))
);
CREATE INDEX mcp_registry_servers_live_idx ON mcp_registry_servers (lower(title)) WHERE removed_at IS NULL;

ALTER TABLE mcp_registry_servers ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_registry_servers FORCE ROW LEVEL SECURITY;
CREATE POLICY catalog ON mcp_registry_servers USING (true) WITH CHECK (true);

GRANT SELECT, INSERT, UPDATE ON mcp_registry_servers TO locksmith_app;

RESET ROLE;
