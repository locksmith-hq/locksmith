-- The person who decides on a held relay call sees what the call sends (owner, 2026-12-22). Before this they saw its
-- method, host and path only, and said yes to a body they could not read.
--
-- `request_body` holds what the gateway shows of the body: `text` (credentials already cut out there, at most 4096
-- bytes), its whole size (`bytes`), and whether the text was cut short (`truncated`) or had something cut out
-- (`redacted`). It lives only while the approval is open: the trigger drops it the moment the approval is decided,
-- expires or is withdrawn, whoever writes that change. It never goes to the audit log, a notification or a log line.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE agent_approvals ADD COLUMN request_body jsonb
    CHECK (request_body IS NULL OR (jsonb_typeof(request_body) = 'object'
                                    AND octet_length(request_body::text) <= 32768));

CREATE FUNCTION drop_decided_request_body() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    IF NEW.state <> 'open' THEN
        NEW.request_body := NULL;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER drop_decided_request_body BEFORE INSERT OR UPDATE ON agent_approvals
    FOR EACH ROW EXECUTE FUNCTION drop_decided_request_body();

RESET ROLE;
