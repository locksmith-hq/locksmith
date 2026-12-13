-- Each MCP server shows a status (owner request 2026-12-13, design CV-2 and CV-6 in roadmap
-- verified-connections-and-mcp-directory.md): whether the gateway last reached it, signed in and listed its tools.
--
-- `check_outcome` is the last check's answer: `ok`, or the gateway's fixed reason (`upstream_error`,
-- `upstream_unreachable`, ...). `checked_at` is when. Connect writes `ok` (it saves only after a check that worked),
-- an owner's, admin's or steward's Check now and the daily re-check write either, and an agent listing the server's
-- tools through the gateway writes `ok`. A new URL or credential is saved only after a check that worked: `ok` too.
-- `NULL` means never checked (servers connected before this migration).
--
-- The daily re-check is a job in the database, like automatic syncs (migration 0070): `mcp_server_check_jobs` holds
-- one row per org that has servers, with the time its next pass is due. The job claims one org with
-- `FOR UPDATE SKIP LOCKED` and no org bound, then binds it before it reads a server.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE mcp_servers
    ADD COLUMN check_outcome text CHECK (check_outcome ~ '^[a-z_]{1,40}$'),
    ADD COLUMN checked_at    timestamptz;

CREATE TABLE mcp_server_check_jobs (
    org_id uuid        PRIMARY KEY REFERENCES orgs (id),
    -- When the org's next re-check pass is due; NULL when it has no server.
    due_at timestamptz
);
CREATE INDEX mcp_server_check_jobs_due_idx ON mcp_server_check_jobs (due_at) WHERE due_at IS NOT NULL;

ALTER TABLE mcp_server_check_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_server_check_jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mcp_server_check_jobs
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
-- The job finds and locks a due org with no org bound (SELECT ... FOR UPDATE needs both policies), then binds that
-- org before it changes anything.
CREATE POLICY job_claim_select ON mcp_server_check_jobs
    FOR SELECT TO locksmith_app
    USING (true);
CREATE POLICY job_claim_lock ON mcp_server_check_jobs
    FOR UPDATE TO locksmith_app
    USING (true)
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT ON mcp_server_check_jobs TO locksmith_app;
GRANT UPDATE (due_at) ON mcp_server_check_jobs TO locksmith_app;

-- A new server puts its org on the job list, due a day later (Connect has just checked it).
CREATE FUNCTION mcp_server_check_enqueue() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    INSERT INTO mcp_server_check_jobs AS j (org_id, due_at)
        VALUES (NEW.org_id, now() + interval '1 day')
        ON CONFLICT (org_id) DO UPDATE SET due_at = coalesce(j.due_at, now() + interval '1 day');
    RETURN NULL;
END
$$;
-- A server turned back on queues its org again too: a pass over an org with no server on leaves it unqueued.
CREATE TRIGGER mcp_server_check_enqueue AFTER INSERT OR UPDATE OF enabled ON mcp_servers
    FOR EACH ROW WHEN (NEW.enabled) EXECUTE FUNCTION mcp_server_check_enqueue();

-- Servers connected before this migration were never checked: their orgs are due at once. As the bootstrap login
-- this sees every row; a later run as locksmith_owner sees none under FORCE RLS and changes nothing.
RESET ROLE;
INSERT INTO mcp_server_check_jobs (org_id, due_at)
    SELECT DISTINCT org_id, now() FROM mcp_servers
    ON CONFLICT (org_id) DO NOTHING;
