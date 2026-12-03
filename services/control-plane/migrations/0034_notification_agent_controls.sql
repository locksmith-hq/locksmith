-- N1 (thread "Build notifications with Resend email", owner decision 2026-12-03): the agent controls of T8 become
-- notifiable, and email delivery keeps its retry schedule in the database.
--
-- 1. Default rules for `agents.paused`, `agents.resumed` and `session.revoked`. A pause or a revoke is a security
--    act, so the org owners get it in the inbox and by email by default (owner email alerts are in every plan);
--    a resume is inbox only. Slack rows exist and start off. Existing rows are never changed.
-- 2. `notification_deliveries.next_attempt_at` (when a pending delivery may be tried again, also its claim) and
--    `sent_at` (for the per-org cap of 60 emails a minute). The API runs in short-lived processes (Lambda), so a
--    backoff or a cap kept in memory would be lost between requests.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE notification_deliveries
    ADD COLUMN next_attempt_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN sent_at         timestamptz;
GRANT UPDATE (next_attempt_at, sent_at) ON notification_deliveries TO locksmith_app;
DROP INDEX notification_deliveries_pending_idx;
CREATE INDEX notification_deliveries_pending_idx ON notification_deliveries (org_id, channel, next_attempt_at)
    WHERE state = 'pending';

CREATE OR REPLACE FUNCTION notification_defaults_for_org() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    INSERT INTO notification_rules (org_id, kind, channel, audience, enabled)
        SELECT NEW.id, k.kind, c.channel, 'owner', c.channel = 'inbox'
        FROM (VALUES ('relay.denied'), ('git.denied'), ('grant.revoked'), ('agent.deleted'), ('agents.resumed'))
            AS k (kind)
        CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
        ON CONFLICT (org_id, kind, channel) DO NOTHING;
    INSERT INTO notification_rules (org_id, kind, channel, audience, enabled)
        SELECT NEW.id, k.kind, c.channel, 'owner', c.channel IN ('inbox', 'email')
        FROM (VALUES ('honey.triggered'), ('agents.paused'), ('session.revoked')) AS k (kind)
        CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
        ON CONFLICT (org_id, kind, channel) DO NOTHING;
    INSERT INTO notification_cursors (org_id) VALUES (NEW.id) ON CONFLICT (org_id) DO NOTHING;
    RETURN NULL;
END
$$;

RESET ROLE;

-- Existing orgs. The bootstrap login sees every row; a later run as locksmith_owner sees none under FORCE RLS and
-- adds nothing.
INSERT INTO notification_rules (org_id, kind, channel, audience, enabled)
    SELECT o.id, k.kind, c.channel, 'owner', (c.channel = 'inbox' OR (k.email AND c.channel = 'email'))
    FROM orgs o
    CROSS JOIN (VALUES ('agents.paused', true), ('session.revoked', true), ('agents.resumed', false)) AS k (kind, email)
    CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
    ON CONFLICT (org_id, kind, channel) DO NOTHING;
