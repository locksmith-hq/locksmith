-- Security watch: decoy secrets that trip, detections written to the ledger, and the settings and hooks the paid
-- plans tune. Diagram: docs/architecture-schema-security.html.
--
-- * Decoys are the honey secrets of migration 0021 (`secrets.kind = 'honey'`). Nothing here changes that table:
--   the API now creates them, refuses every use of one and writes `honey.triggered` to the ledger.
-- * Detections read the ledger after a cursor, like the notification fan-out (migration 0020), and append their
--   findings back to it as `security.alert` events, so an alert is as tamper-evident as what it is about. The
--   cursor is a column of `notification_cursors`, the table the fan-out job already lists with no org bound.
--   `respond_seq` is the cursor of a paid build's responder (webhooks, automatic response); the open build never
--   moves it. NULL means not started: the first pass starts at the org's current head, so old history raises
--   nothing.
-- * `security_rule_settings` overrides a detection's built-in threshold and window, or switches it off. No row:
--   the built-in default. Only a paid build writes rows (Team); the open build reads them.
-- * `security_hooks` are the HTTPS endpoints a paid build sends security events to, each body signed with the
--   install's hybrid (Ed25519 + ML-DSA-65) key. A URL is not a credential: the receiver checks the signature
--   against the public key, so no shared secret is stored.
-- * `security.alert` is notified to owners in the inbox and by email by default, like `honey.triggered`.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE notification_cursors
    ADD COLUMN detect_seq  bigint CHECK (detect_seq >= 0),
    ADD COLUMN respond_seq bigint CHECK (respond_seq >= 0);
GRANT UPDATE (detect_seq, respond_seq) ON notification_cursors TO locksmith_app;

CREATE TABLE security_rule_settings (
    org_id         uuid        NOT NULL REFERENCES orgs (id),
    -- The closed set of detections (`ls_control_plane::security::Rule`).
    rule           text        NOT NULL CHECK (rule IN ('denied_burst', 'sign_in_failures')),
    enabled        boolean     NOT NULL DEFAULT true,
    -- How many matching events inside the window raise an alert.
    threshold      integer     NOT NULL CHECK (threshold BETWEEN 2 AND 10000),
    window_minutes integer     NOT NULL CHECK (window_minutes BETWEEN 1 AND 1440),
    updated_by     uuid,
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, rule)
);
ALTER TABLE security_rule_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_rule_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON security_rule_settings
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON security_rule_settings TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON security_rule_settings
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

CREATE TABLE security_hooks (
    org_id          uuid        NOT NULL REFERENCES orgs (id),
    -- Addressed by name in the API: no internal id leaves it.
    name            text        NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,39}$'),
    -- HTTPS only, no userinfo; the paid build also refuses private and internal addresses when it sends.
    url             text        NOT NULL CHECK (url ~ '^https://[^/@[:space:]]+(/[^[:space:]]*)?$' AND length(url) <= 2048),
    enabled         boolean     NOT NULL DEFAULT true,
    created_by      uuid,
    created_at      timestamptz NOT NULL DEFAULT now(),
    -- The newest delivery: when, the HTTP status (NULL when no answer came) and failures in a row.
    last_attempt_at timestamptz,
    last_status     integer     CHECK (last_status BETWEEN 100 AND 599),
    failures        integer     NOT NULL DEFAULT 0 CHECK (failures >= 0),
    PRIMARY KEY (org_id, name)
);
ALTER TABLE security_hooks ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_hooks FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON security_hooks
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON security_hooks TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON security_hooks
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

-- Finding a decoy's recent trip, and listing an org's security events newest first.
CREATE INDEX audit_events_security_idx ON audit_events (org_id, kind, at DESC)
    WHERE kind IN ('honey.triggered', 'security.alert');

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
        FROM (VALUES ('honey.triggered'), ('agents.paused'), ('session.revoked'), ('auth.sign_in_pass.given'),
                     ('binding.pinned'), ('security.alert'))
            AS k (kind)
        CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
        ON CONFLICT (org_id, kind, channel) DO NOTHING;
    INSERT INTO notification_cursors (org_id) VALUES (NEW.id) ON CONFLICT (org_id) DO NOTHING;
    RETURN NULL;
END
$$;

-- The paid parts of the security watch, by plan (decision for the plan's owner; these are the defaults). Limits stay
-- empty here like every limit (0042): self-hosted has no limits, and Locksmith Cloud sets `decoys` per plan.
UPDATE plans SET features = features || ARRAY['security_tuning', 'security_hooks'], updated_at = now()
 WHERE id IN ('team', 'enterprise') AND NOT ('security_tuning' = ANY (features));
UPDATE plans SET features = features || ARRAY['auto_response'], updated_at = now()
 WHERE id = 'enterprise' AND NOT ('auto_response' = ANY (features));

RESET ROLE;

-- Existing orgs. The bootstrap login sees every row; a later run as locksmith_owner sees none under FORCE RLS and
-- adds nothing.
INSERT INTO notification_rules (org_id, kind, channel, audience, enabled)
    SELECT o.id, 'security.alert', c.channel, 'owner', c.channel IN ('inbox', 'email')
    FROM orgs o
    CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
    ON CONFLICT (org_id, kind, channel) DO NOTHING;
