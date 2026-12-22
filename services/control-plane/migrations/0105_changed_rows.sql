-- Point-in-time recovery, slice P0 (roadmap docs/design/point-in-time-recovery.md): keep the old row on every update
-- of a restorable product table, so a project's state at a past moment can be rebuilt.
--
-- `deleted_rows` (0028) already keeps every deleted row, and secret versions are append-only. What was missing is an
-- update in place (a renamed environment, an edited binding, a changed project role): it overwrote the row. From this
-- migration on, an AFTER UPDATE trigger copies the old row into `changed_rows`. Restoring is a paid feature, but the
-- history is recorded on every plan and every install (RC-6), so an upgrade reaches back at once.
--
-- Both tables now carry:
-- * `project_id`: the project the row belongs to, taken from the row (or, for a row that names only a secret, from
--   that secret, live or deleted in the same transaction), so a restore reads one project's history through an
--   index. Null for workspace rows (bindings, policy settings) and for rows kept before this migration.
-- * `xact_id`: the transaction that made the change (`pg_current_xact_id()`), so "restore to just before this change"
--   is exact, not a guessed minute. Null for rows kept before this migration.
--
-- State of a row at moment T: the earliest `changed_rows` or `deleted_rows` entry for it made after T is the row as it
-- was at T; with none, the live row is, unless it was created after T.
--
-- What is recorded: the tables a restore brings back (projects, environments and their seal keys, secrets, bindings,
-- project settings, access, integrations). Not recorded: secret versions (append-only; the only update re-seals a data
-- key under a newer key and does not change the value), credentials and live state (agents, sessions, tokens, share
-- links, OAuth material), which a restore never brings back. An update that changes nothing but bookkeeping columns
-- (`updated_at`, a secret's `last_used_at`, a sync's run state) is not recorded, so a busy secret or sync does not fill
-- the table.
--
-- Same rules as `deleted_rows`: owner-only, forced row-level security, written only by the SECURITY DEFINER trigger,
-- nothing granted to the app or gateway role, never deleted from but by the retention purge. The purge (not built
-- yet) must keep both tables for at least the longest restore window (Enterprise custom, one year).
SET LOCAL ROLE locksmith_owner;

-- Existing kept rows get no project or transaction: their transactions are gone and their parents may be too. The
-- default is set after the column is added, so it applies to new rows only.
ALTER TABLE deleted_rows
    ADD COLUMN project_id uuid,
    ADD COLUMN xact_id xid8;
ALTER TABLE deleted_rows ALTER COLUMN xact_id SET DEFAULT pg_current_xact_id();
CREATE INDEX deleted_rows_project_idx ON deleted_rows (org_id, project_id, deleted_at) WHERE project_id IS NOT NULL;
-- Finds a row kept earlier in the same transaction (a cascade's parent) in one step, so a large cascade stays linear,
-- and the rows of one change (its leading column).
CREATE INDEX deleted_rows_xact_idx ON deleted_rows (xact_id, table_name, (row->>'id')) WHERE xact_id IS NOT NULL;

CREATE TABLE changed_rows (
    id         uuid        PRIMARY KEY DEFAULT uuidv7(),
    org_id     uuid        NOT NULL REFERENCES orgs (id),
    project_id uuid,
    table_name text        NOT NULL,
    row        jsonb       NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now(),
    xact_id    xid8        NOT NULL DEFAULT pg_current_xact_id()
);
CREATE INDEX changed_rows_project_idx ON changed_rows (org_id, project_id, changed_at) WHERE project_id IS NOT NULL;
CREATE INDEX changed_rows_org_idx ON changed_rows (org_id, table_name, changed_at);
CREATE INDEX changed_rows_age_idx ON changed_rows (changed_at);
CREATE INDEX changed_rows_xact_idx ON changed_rows (xact_id);

ALTER TABLE changed_rows ENABLE ROW LEVEL SECURITY;
ALTER TABLE changed_rows FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON changed_rows
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
-- As for `deleted_rows`: only the trigger writes, under the row's own org, also when no org is bound.
CREATE POLICY keep_insert ON changed_rows FOR INSERT WITH CHECK (true);

-- The project a kept row belongs to. Runs inside the keeping triggers, as the owner, under the bound org.
CREATE FUNCTION kept_row_project(t text, r jsonb) RETURNS uuid
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    p uuid;
BEGIN
    IF t = 'projects' THEN
        RETURN (r->>'id')::uuid;
    END IF;
    IF r ? 'project_id' THEN
        RETURN (r->>'project_id')::uuid;
    END IF;
    IF r->>'secret_id' IS NOT NULL THEN
        SELECT s.project_id INTO p FROM secrets s WHERE s.id = (r->>'secret_id')::uuid;
        IF p IS NULL THEN
            -- Deleted by a cascade in this transaction: the secret was kept a moment ago.
            SELECT (d.row->>'project_id')::uuid INTO p
              FROM deleted_rows d
             WHERE d.xact_id = pg_current_xact_id()
               AND d.table_name = 'secrets'
               AND d.row->>'id' = r->>'secret_id'
             LIMIT 1;
        END IF;
        RETURN p;
    END IF;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION kept_row_project(text, jsonb) FROM PUBLIC;

-- Same function name, so every existing `keep_deleted_row` trigger now fills the project too.
CREATE OR REPLACE FUNCTION keep_deleted_row() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    old_row jsonb := to_jsonb(OLD);
BEGIN
    INSERT INTO deleted_rows (org_id, project_id, table_name, row)
    VALUES (OLD.org_id, kept_row_project(TG_TABLE_NAME, old_row), TG_TABLE_NAME, old_row);
    RETURN OLD;
END
$$;
REVOKE ALL ON FUNCTION keep_deleted_row() FROM PUBLIC;

-- Trigger arguments name the bookkeeping columns of that table: an update that changes only those (and
-- `updated_at`) is not a change a restore would undo, and is not kept.
CREATE FUNCTION keep_changed_row() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    old_row jsonb := to_jsonb(OLD);
    old_cmp jsonb := to_jsonb(OLD) - 'updated_at';
    new_cmp jsonb := to_jsonb(NEW) - 'updated_at';
    i int;
BEGIN
    FOR i IN 0 .. TG_NARGS - 1 LOOP
        -- A misspelled or renamed column would make every bookkeeping update kept, with nothing to show it.
        IF NOT old_row ? TG_ARGV[i] THEN
            RAISE EXCEPTION 'keep_changed_row on %: no column %', TG_TABLE_NAME, TG_ARGV[i];
        END IF;
        old_cmp := old_cmp - TG_ARGV[i];
        new_cmp := new_cmp - TG_ARGV[i];
    END LOOP;
    IF old_cmp = new_cmp THEN
        RETURN NULL;
    END IF;
    INSERT INTO changed_rows (org_id, project_id, table_name, row)
    VALUES (OLD.org_id, kept_row_project(TG_TABLE_NAME, old_row), TG_TABLE_NAME, old_row);
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION keep_changed_row() FROM PUBLIC;

-- AFTER, so the row kept is the one a BEFORE trigger did not cancel, and NEW is final.
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'projects', 'environments', 'environment_seal_keys',
        'gateway_bindings', 'gateway_binding_defs', 'default_environments', 'policy_settings',
        'production_access', 'project_members', 'access_grants', 'agent_grants', 'agent_scope_grants'
    ] LOOP
        EXECUTE format(
            'CREATE TRIGGER keep_changed_row AFTER UPDATE ON %I FOR EACH ROW '
            'WHEN (OLD.* IS DISTINCT FROM NEW.*) EXECUTE FUNCTION keep_changed_row()',
            t
        );
    END LOOP;
END
$$;
-- A connection check stamps `checked_at` (migration 0102).
CREATE TRIGGER keep_changed_row AFTER UPDATE ON integration_connections FOR EACH ROW
    WHEN (OLD.* IS DISTINCT FROM NEW.*) EXECUTE FUNCTION keep_changed_row('checked_at');
-- A secret's use stamps `last_used_at` (the gateway, on every relay).
CREATE TRIGGER keep_changed_row AFTER UPDATE ON secrets FOR EACH ROW
    WHEN (OLD.* IS DISTINCT FROM NEW.*) EXECUTE FUNCTION keep_changed_row('last_used_at');
-- A sync's runs write its state and `managed` (the remote names it wrote, which a restore does not change); only
-- its settings are restorable.
CREATE TRIGGER keep_changed_row AFTER UPDATE ON integration_syncs FOR EACH ROW
    WHEN (OLD.* IS DISTINCT FROM NEW.*) EXECUTE FUNCTION keep_changed_row(
        'managed', 'state', 'stale', 'stale_since', 'last_run_at', 'last_error', 'last_report', 'attempts', 'retry_at'
    );

RESET ROLE;
