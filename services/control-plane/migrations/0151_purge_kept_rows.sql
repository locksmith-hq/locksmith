-- The retention purge: the only thing that removes rows from `deleted_rows` (0028) and `changed_rows` (0105).
--
-- * `purge_kept_rows(days, max)` removes up to `max` rows the bound workspace kept more than `days` days ago.
-- * `purge_kept_account_rows(days, max)` does it for the deleted account rows that belong to no workspace (0122).
--
-- A purged row leaves its id and public id in `purged_ids`, nothing else of it, so an audit event about it still says
-- which item it was. `deleted_public_ids` (0056) reads them too.
--
-- Both tables stay owner-only: the API may call these functions and nothing else. Neither removes a row kept in the last
-- 30 days, whatever it is asked, so a mistake in a setting or in the API cannot empty the history. The API asks for more
-- days where a workspace's plan can restore further back (`src/purge.rs`). They touch no live row, no organization and
-- no audit event.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE purged_ids (
    org_id    uuid NOT NULL REFERENCES orgs (id),
    id        uuid NOT NULL,
    public_id text NOT NULL,
    PRIMARY KEY (org_id, id)
);
ALTER TABLE purged_ids ENABLE ROW LEVEL SECURITY;
ALTER TABLE purged_ids FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON purged_ids
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());

CREATE OR REPLACE FUNCTION deleted_public_ids(ids uuid[]) RETURNS TABLE (id uuid, public_id text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
    SELECT (d.row ->> 'id')::uuid, d.row ->> 'public_id'
      FROM deleted_rows d
     WHERE d.org_id = current_org_id()
       AND d.row ? 'public_id'
       AND (d.row ->> 'id')::uuid = ANY (ids)
    UNION ALL
    SELECT p.id, p.public_id FROM purged_ids p WHERE p.org_id = current_org_id() AND p.id = ANY (ids)
$$;

CREATE FUNCTION purge_kept_rows(p_days integer, p_max integer) RETURNS integer
    LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    org    uuid := current_org_id();
    cutoff timestamptz := now() - make_interval(days => greatest(p_days, 30));
    n      integer;
    m      integer;
BEGIN
    IF org IS NULL THEN
        RAISE EXCEPTION 'purge_kept_rows: no workspace bound';
    END IF;
    WITH gone AS (
        DELETE FROM deleted_rows WHERE id IN (
            SELECT id FROM deleted_rows WHERE org_id = org AND deleted_at < cutoff
             LIMIT p_max FOR UPDATE SKIP LOCKED)
        RETURNING row
    ), named AS (
        INSERT INTO purged_ids (org_id, id, public_id)
        SELECT org, (row ->> 'id')::uuid, row ->> 'public_id' FROM gone WHERE row ? 'id' AND row ->> 'public_id' <> ''
        ON CONFLICT DO NOTHING
    )
    SELECT count(*) INTO n FROM gone;
    DELETE FROM changed_rows WHERE id IN (
        SELECT id FROM changed_rows WHERE org_id = org AND changed_at < cutoff
         LIMIT p_max - n FOR UPDATE SKIP LOCKED);
    GET DIAGNOSTICS m = ROW_COUNT;
    RETURN n + m;
END
$$;
REVOKE ALL ON FUNCTION purge_kept_rows(integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION purge_kept_rows(integer, integer) TO locksmith_app;

-- Forced row-level security hides account rows from the owner too, unless their user is bound. These let the owner (so
-- only the function below) see and remove the old ones. FOR UPDATE needs the UPDATE policy; nothing may change a row.
CREATE POLICY purge_account_select ON deleted_rows FOR SELECT TO locksmith_owner
    USING (org_id IS NULL AND deleted_at < now() - interval '30 days');
CREATE POLICY purge_account_lock ON deleted_rows FOR UPDATE TO locksmith_owner
    USING (org_id IS NULL AND deleted_at < now() - interval '30 days') WITH CHECK (false);
CREATE POLICY purge_account_delete ON deleted_rows FOR DELETE TO locksmith_owner
    USING (org_id IS NULL AND deleted_at < now() - interval '30 days');

CREATE FUNCTION purge_kept_account_rows(p_days integer, p_max integer) RETURNS integer
    LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    n integer;
BEGIN
    DELETE FROM deleted_rows WHERE id IN (
        SELECT id FROM deleted_rows
         WHERE org_id IS NULL AND deleted_at < now() - make_interval(days => greatest(p_days, 30))
         LIMIT p_max FOR UPDATE SKIP LOCKED);
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n;
END
$$;
REVOKE ALL ON FUNCTION purge_kept_account_rows(integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION purge_kept_account_rows(integer, integer) TO locksmith_app;

RESET ROLE;
