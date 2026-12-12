-- Workspace holds (0070): owners are told in their inbox when a hold stops part or all of the workspace and when it
-- lifts (`workspace.held`, `workspace.released`), whoever placed it: billing, a security quarantine or a quota. Email
-- starts off, since the service that placed a hold usually writes its own email (billing does); owners can turn it on.
-- The owners' own agent pause keeps `agents.paused` and is not told twice (the fan-out skips its hold).
-- Replaces the defaults function from 0067 so new orgs get the rows, and backfills the orgs that already exist.
-- Existing rows are never changed.
SET LOCAL ROLE locksmith_owner;

CREATE OR REPLACE FUNCTION notification_defaults_for_org() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    INSERT INTO notification_rules (org_id, kind, channel, audience, enabled)
        SELECT NEW.id, k.kind, c.channel, 'owner', c.channel = 'inbox'
        FROM (VALUES ('relay.denied'), ('git.denied'), ('grant.revoked'), ('agent.deleted'), ('agents.resumed'),
                     ('workspace.held'), ('workspace.released'))
            AS k (kind)
        CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
        ON CONFLICT (org_id, kind, channel) DO NOTHING;
    INSERT INTO notification_rules (org_id, kind, channel, audience, enabled)
        SELECT NEW.id, k.kind, c.channel, 'owner', c.channel IN ('inbox', 'email')
        FROM (VALUES ('honey.triggered'), ('agents.paused'), ('session.revoked'), ('auth.sign_in_pass.given'),
                     ('binding.pinned'))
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
    SELECT o.id, k.kind, c.channel, 'owner', c.channel = 'inbox'
    FROM orgs o
    CROSS JOIN (VALUES ('workspace.held'), ('workspace.released')) AS k (kind)
    CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
    ON CONFLICT (org_id, kind, channel) DO NOTHING;
