-- Sign-in passes (locksmith-roadmap docs/design/email-codes-and-sign-in-rules.md, slice M3, decision MF-7): a member
-- who cannot reach their email asks a workspace owner or admin, who lets them into that workspace without a code for
-- 24 hours. Tenanted by the workspace. A pass is never changed or removed: a new one is given instead.
--
-- Owners get `auth.sign_in_pass.given` in their inbox and by email by default (a security act, like a pause).
SET LOCAL ROLE locksmith_owner;

CREATE TABLE sign_in_passes (
    id         uuid        PRIMARY KEY DEFAULT uuidv7(),
    org_id     uuid        NOT NULL REFERENCES orgs (id),
    user_id    uuid        NOT NULL REFERENCES users (id),
    given_by   uuid        NOT NULL REFERENCES users (id),
    given_at   timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL CHECK (expires_at > given_at),
    CHECK (given_by <> user_id)
);
CREATE INDEX sign_in_passes_user_idx ON sign_in_passes (org_id, user_id, expires_at DESC);

ALTER TABLE sign_in_passes ENABLE ROW LEVEL SECURITY;
ALTER TABLE sign_in_passes FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON sign_in_passes
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT ON sign_in_passes TO locksmith_app;

CREATE TRIGGER keep_deleted_row BEFORE DELETE ON sign_in_passes
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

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
        FROM (VALUES ('honey.triggered'), ('agents.paused'), ('session.revoked'), ('auth.sign_in_pass.given'))
            AS k (kind)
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
    SELECT o.id, 'auth.sign_in_pass.given', c.channel, 'owner', c.channel IN ('inbox', 'email')
    FROM orgs o
    CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
    ON CONFLICT (org_id, kind, channel) DO NOTHING;
