-- A connection's health (plan easier-integrations.md, slice S2; roadmap verified-connections CV2): whether the gateway
-- can still sign in with it. A pass (the check before save, Check now, a sync that ran) makes it `ok`; a sign-in the
-- provider refused, or a sign-in secret the gateway could not open, makes it `failing` with that fixed reason, so a
-- broken connection shows on the Integrations page before anyone wonders why a sync stopped. `unchecked` is a
-- connection saved before checks existed that nothing has signed in with since.
SET LOCAL ROLE locksmith_owner;

-- Health is bookkeeping, not a setting a restore would undo (migration 0105): the trigger leaves it out.
DROP TRIGGER keep_changed_row ON integration_connections;
CREATE TRIGGER keep_changed_row AFTER UPDATE ON integration_connections FOR EACH ROW
    WHEN (OLD.* IS DISTINCT FROM NEW.*)
    EXECUTE FUNCTION keep_changed_row('checked_at', 'status', 'status_reason', 'status_at');

ALTER TABLE integration_connections
    ADD COLUMN status        text NOT NULL DEFAULT 'unchecked' CHECK (status IN ('ok', 'failing', 'unchecked')),
    -- The gateway's fixed reason for `failing` (`auth`, `decrypt`, `not_found`...); never the provider's own text.
    ADD COLUMN status_reason text CHECK (status_reason ~ '^[a-z_]{1,40}$'),
    -- When the status was last learned.
    ADD COLUMN status_at     timestamptz;

UPDATE integration_connections SET status = 'ok', status_at = checked_at WHERE checked_at IS NOT NULL;
