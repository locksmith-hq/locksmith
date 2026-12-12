-- Syncs run by themselves (secrets-provider integrations): a sync with `auto_sync` that went stale runs a short
-- while later, so a burst of edits makes one run; a run that failed for a reason that may pass (the other system
-- did not answer, asked to slow down, the gateway was away) is tried again with a growing wait.
--
-- `stale_since`: when the sync last went from up to date to stale (the wait before an automatic run counts from it).
-- `attempts`: automatic tries in a row that failed and may be retried; back to 0 after a run that worked or a change.
-- `retry_at`: when the next automatic try is due, while one is planned.
--
-- The API's background job has to find the orgs that have work without binding an org first, so
-- `integration_sync_jobs` holds one row per org (no names, no settings) with the earliest time something may be
-- due, and lets the app role list it with no org bound (the job_claim policy of migrations 0010 and 0020). The job
-- then binds one org per transaction, like every other request. A trigger on `integration_syncs` keeps the row.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE integration_syncs
    ADD COLUMN stale_since timestamptz,
    ADD COLUMN attempts    integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    ADD COLUMN retry_at    timestamptz;

CREATE INDEX integration_syncs_auto_due_idx ON integration_syncs (org_id)
    WHERE auto_sync AND (stale OR retry_at IS NOT NULL);

CREATE TABLE integration_sync_jobs (
    org_id uuid        PRIMARY KEY REFERENCES orgs (id),
    -- The earliest time one of the org's syncs may be due; NULL when none waits.
    due_at timestamptz
);
CREATE INDEX integration_sync_jobs_due_idx ON integration_sync_jobs (due_at) WHERE due_at IS NOT NULL;

ALTER TABLE integration_sync_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE integration_sync_jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON integration_sync_jobs
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
-- The job finds and locks a due org with no org bound (SELECT ... FOR UPDATE needs both policies), then binds that
-- org before it changes anything.
CREATE POLICY job_claim_select ON integration_sync_jobs
    FOR SELECT TO locksmith_app
    USING (true);
CREATE POLICY job_claim_lock ON integration_sync_jobs
    FOR UPDATE TO locksmith_app
    USING (true)
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT ON integration_sync_jobs TO locksmith_app;
GRANT UPDATE (due_at) ON integration_sync_jobs TO locksmith_app;

-- Going stale starts the wait and forgets earlier failed tries: it is new work.
CREATE FUNCTION integration_sync_went_stale() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    IF NEW.stale AND (TG_OP = 'INSERT' OR NOT OLD.stale) THEN
        NEW.stale_since := now();
        NEW.attempts := 0;
        NEW.retry_at := NULL;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER integration_sync_went_stale BEFORE INSERT OR UPDATE OF stale ON integration_syncs
    FOR EACH ROW EXECUTE FUNCTION integration_sync_went_stale();

-- A sync that may need an automatic run puts its org on the job list (or moves the org's time earlier).
CREATE FUNCTION integration_sync_enqueue() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    IF NEW.auto_sync AND (NEW.stale OR NEW.retry_at IS NOT NULL) THEN
        INSERT INTO integration_sync_jobs AS j (org_id, due_at)
            VALUES (NEW.org_id, now())
            ON CONFLICT (org_id) DO UPDATE SET due_at = least(coalesce(j.due_at, now()), now());
    END IF;
    RETURN NULL;
END
$$;
CREATE TRIGGER integration_sync_enqueue AFTER INSERT OR UPDATE OF stale, retry_at, auto_sync ON integration_syncs
    FOR EACH ROW EXECUTE FUNCTION integration_sync_enqueue();

RESET ROLE;

-- Syncs that exist already (a stack migrated before this file): a stale one counts as stale from now, and its org
-- gets a job row. As the bootstrap login this sees every row; a later run as locksmith_owner sees none under FORCE
-- RLS and changes nothing.
UPDATE integration_syncs SET stale_since = now() WHERE stale AND stale_since IS NULL;
INSERT INTO integration_sync_jobs (org_id, due_at)
    SELECT DISTINCT org_id, now() FROM integration_syncs WHERE auto_sync AND stale
    ON CONFLICT (org_id) DO NOTHING;
