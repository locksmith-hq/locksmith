-- Every id the API shows is a public id (owner, 2026-12-08: the console shows only public ids, in the page and in its
-- links). Handlers keep working with uuids: one layer at the API's edge (`src/public_id_layer.rs`) swaps the public ids
-- in a request for uuids and the uuids in a response for public ids. It looks both up here.
--
-- `public_ids` maps each public id to its row's uuid for every table with a `public_id` column, deleted rows
-- included (a row moved to `deleted_rows` keeps its entry, so an old event still names it). It holds ids only, no
-- tenant data, so every role may read it; rows are added only by the `register_public_id` trigger.
--
-- `project_members` (the paid build's project roles) and `gateway_binding_defs` (the Bindings page) get public ids
-- too.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE project_members ADD COLUMN public_id text NOT NULL DEFAULT new_public_id('pmb')
    CHECK (public_id ~ '^pmb_[A-Za-z0-9]{14}$');
CREATE UNIQUE INDEX project_members_public_id_key ON project_members (public_id);
ALTER TABLE gateway_binding_defs ADD COLUMN public_id text NOT NULL DEFAULT new_public_id('bnd')
    CHECK (public_id ~ '^bnd_[A-Za-z0-9]{14}$');
CREATE UNIQUE INDEX gateway_binding_defs_public_id_key ON gateway_binding_defs (public_id);

CREATE TABLE public_ids (
    public_id text PRIMARY KEY CHECK (public_id ~ '^[a-z]{2,3}_[A-Za-z0-9]{14}$'),
    id        uuid NOT NULL UNIQUE
);
ALTER TABLE public_ids ENABLE ROW LEVEL SECURITY;
ALTER TABLE public_ids FORCE ROW LEVEL SECURITY;
CREATE POLICY public_ids_read ON public_ids FOR SELECT USING (true);
CREATE POLICY public_ids_register ON public_ids FOR INSERT TO locksmith_owner WITH CHECK (true);
GRANT SELECT ON public_ids TO locksmith_app;

CREATE FUNCTION register_public_id() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    INSERT INTO public_ids (public_id, id) VALUES (NEW.public_id, NEW.id) ON CONFLICT DO NOTHING;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION register_public_id() FROM PUBLIC;

ALTER TABLE deleted_rows NO FORCE ROW LEVEL SECURITY;
UPDATE deleted_rows SET row = row || jsonb_build_object('public_id', new_public_id('pmb'))
 WHERE table_name = 'project_members' AND NOT row ? 'public_id';
UPDATE deleted_rows SET row = row || jsonb_build_object('public_id', new_public_id('bnd'))
 WHERE table_name = 'gateway_binding_defs' AND NOT row ? 'public_id';
INSERT INTO public_ids (public_id, id)
SELECT row ->> 'public_id', (row ->> 'id')::uuid FROM deleted_rows
 WHERE row ? 'public_id' AND row ? 'id'
ON CONFLICT DO NOTHING;
ALTER TABLE deleted_rows FORCE ROW LEVEL SECURITY;

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'orgs', 'users', 'agent_sessions', 'audit_events', 'audit_verify_runs', 'projects', 'environments',
        'secrets', 'agents', 'agent_grants', 'agent_scope_grants', 'access_grants', 'production_access', 'groups',
        'invites', 'secret_shares', 'notifications', 'announcements', 'mcp_clients', 'workload_identities',
        'project_members', 'gateway_binding_defs'
    ] LOOP
        -- FORCE'd tables show the owner nothing with no org bound: lift it while the existing rows are copied.
        EXECUTE format('ALTER TABLE %I NO FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'INSERT INTO public_ids (public_id, id) SELECT public_id, id FROM %I ON CONFLICT DO NOTHING', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE TRIGGER register_public_id AFTER INSERT ON %I FOR EACH ROW EXECUTE FUNCTION register_public_id()',
            t);
    END LOOP;
END
$$;
