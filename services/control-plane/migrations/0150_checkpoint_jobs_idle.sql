-- The checkpoint job looked at every org every few seconds, and wrote to each one's row, whether or not anything had
-- happened there. An org whose last event has a checkpoint is now marked idle, and a pass skips it until its next event.
--
-- No event is missed: the job marks an org idle only while it holds the org's audit_heads row, which every append holds
-- until it commits. So an append either came first, and the job sees its event, or comes after, and sees the mark.
-- An append writes here only when the org is idle, and no pass holds an idle row, so appends still never wait on a
-- checkpoint signature.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE audit_checkpoint_jobs ADD COLUMN idle boolean NOT NULL DEFAULT false;
GRANT UPDATE (idle) ON audit_checkpoint_jobs TO locksmith_app;

DROP INDEX audit_checkpoint_jobs_checked_idx;
CREATE INDEX audit_checkpoint_jobs_awake_idx ON audit_checkpoint_jobs (checked_at, org_id) WHERE NOT idle;

-- Runs as the appending role under its org binding, like audit_checkpoint_job_for_head.
CREATE FUNCTION audit_checkpoint_job_wake() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    UPDATE audit_checkpoint_jobs SET idle = false WHERE org_id = NEW.org_id AND idle;
    RETURN NULL;
END
$$;

CREATE TRIGGER audit_heads_checkpoint_wake
    AFTER UPDATE OF seq ON audit_heads
    FOR EACH ROW EXECUTE FUNCTION audit_checkpoint_job_wake();

RESET ROLE;
