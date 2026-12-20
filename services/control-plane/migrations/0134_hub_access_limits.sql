-- Workspace limits on what apps authorized on the hub MCP may be given (change m2-hub-limits).
--
-- One row per workspace: the most each area of hub tools may reach (`levels`), and the most it may reach in a
-- production environment (`production_levels`), as `{"<area>": "<level>"}`. An area left out has no limit. The open
-- build reads the row and enforces it on every Authorize and every call; writing it is the paid `mcp_app_limits`
-- feature (Team), so a workspace without the feature has no row and no limit.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE hub_access_limits (
    org_id            uuid        PRIMARY KEY REFERENCES orgs (id),
    levels            jsonb       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(levels) = 'object'),
    production_levels jsonb       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(production_levels) = 'object'),
    updated_by        uuid        REFERENCES users (id),
    updated_at        timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE hub_access_limits ENABLE ROW LEVEL SECURITY;
ALTER TABLE hub_access_limits FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON hub_access_limits
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON hub_access_limits TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON hub_access_limits
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

UPDATE plans SET features = array_append(features, 'mcp_app_limits'), updated_at = now()
 WHERE id IN ('team', 'enterprise') AND NOT ('mcp_app_limits' = ANY (features));

RESET ROLE;
