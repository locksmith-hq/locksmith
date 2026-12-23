-- Approval before a secret changes (roadmap docs/design/secret-change-approvals.md).
--
-- An environment may ask that another user approves every change to its secrets (`environments.require_approval`). A
-- write there is then kept here instead of being applied: the value already sealed by the browser (or the version to
-- bring back, the new name, or the delete), with who asked. Approving applies it; the server never opens the value.
-- This build reads the setting, holds the changes and turns the setting off. Turning it on, and the pages and routes
-- that decide, belong to a build whose plan has `approvals`.
--
-- A sealed value is bound to its version number, so a secret has at most one open change; when the secret moved on
-- meanwhile (another version, or another name for a rename or a delete) the change is `outdated` and has to be asked
-- for again. The sealed value lives only while the change is open: the trigger drops it the moment the change is
-- decided, whoever writes that, and the copy of a deleted row is kept without it.
--
-- `secret_id` has no foreign key: an approved delete removes the secret, and who asked and who approved it stays.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE environments ADD COLUMN require_approval boolean NOT NULL DEFAULT false;

CREATE TABLE secret_changes (
    id              uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id       text        NOT NULL DEFAULT new_public_id('chg') CHECK (public_id ~ '^chg_[A-Za-z0-9]{14}$'),
    org_id          uuid        NOT NULL REFERENCES orgs (id),
    project_id      uuid        NOT NULL,
    environment_id  uuid        NOT NULL,
    secret_id       uuid        NOT NULL,
    -- The secret's name when the change was asked for, so a decided change still says what it was about.
    secret_name     text        NOT NULL,
    kind            text        NOT NULL CHECK (kind IN ('value', 'restore', 'rename', 'delete')),
    -- The version the secret would get next when the change was asked for: another one now means it moved on.
    next_version    integer     NOT NULL CHECK (next_version >= 1),
    -- The version the change becomes (a value or a restore).
    version         integer     CHECK (version >= 1),
    from_version    integer     CHECK (from_version >= 1),
    ciphertext      bytea,
    wrapped_dek     bytea,
    key_id          text,
    -- The known service the browser saw in the value's prefix (its catalog id), for the relay binding.
    service         text,
    new_name        text,
    new_description text,
    state           text        NOT NULL DEFAULT 'open'
                                CHECK (state IN ('open', 'approved', 'denied', 'withdrawn', 'expired', 'outdated')),
    -- Null when no user asked (the dev-only service under the dev org header).
    requested_by    uuid        REFERENCES users (id),
    decided_by      uuid        REFERENCES users (id),
    decided_at      timestamptz,
    decision_note   text        NOT NULL DEFAULT '' CHECK (length(decision_note) <= 500),
    expires_at      timestamptz NOT NULL DEFAULT now() + interval '7 days',
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, project_id, environment_id)
        REFERENCES environments (org_id, project_id, id) ON DELETE CASCADE,
    CHECK ((kind IN ('value', 'restore')) = (version IS NOT NULL)),
    CHECK ((kind = 'restore') = (from_version IS NOT NULL)),
    CHECK ((kind = 'rename') = (new_name IS NOT NULL)),
    -- An open new value has its sealed value; nothing else ever has one.
    CHECK ((kind = 'value' AND state = 'open')
           = (ciphertext IS NOT NULL AND wrapped_dek IS NOT NULL AND key_id IS NOT NULL)),
    CHECK ((state = 'open') = (decided_at IS NULL))
);
CREATE UNIQUE INDEX secret_changes_public_id_key ON secret_changes (public_id);
CREATE UNIQUE INDEX secret_changes_open_key ON secret_changes (org_id, secret_id) WHERE state = 'open';
CREATE INDEX secret_changes_list_idx ON secret_changes (org_id, project_id, created_at DESC);

ALTER TABLE secret_changes ENABLE ROW LEVEL SECURITY;
ALTER TABLE secret_changes FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON secret_changes
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, DELETE ON secret_changes TO locksmith_app;
GRANT UPDATE (state, decided_by, decided_at, decision_note) ON secret_changes TO locksmith_app;

CREATE FUNCTION drop_decided_seal() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    IF NEW.state <> 'open' THEN
        NEW.ciphertext := NULL;
        NEW.wrapped_dek := NULL;
        NEW.key_id := NULL;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER drop_decided_seal BEFORE INSERT OR UPDATE ON secret_changes
    FOR EACH ROW EXECUTE FUNCTION drop_decided_seal();

-- 0141's function, less the sealed value of an open change that goes with its environment.
CREATE OR REPLACE FUNCTION keep_deleted_row() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
DECLARE
    old_row jsonb := to_jsonb(OLD);
    org uuid := (old_row->>'org_id')::uuid;
BEGIN
    IF TG_TABLE_NAME = 'agent_approvals' THEN
        old_row := old_row - 'request_body';
    ELSIF TG_TABLE_NAME = 'secret_changes' THEN
        old_row := old_row - 'ciphertext' - 'wrapped_dek';
    END IF;
    INSERT INTO deleted_rows (org_id, user_id, project_id, table_name, row)
    VALUES (
        org,
        CASE WHEN org IS NULL THEN (old_row->>'user_id')::uuid END,
        kept_row_project(TG_TABLE_NAME, old_row),
        TG_TABLE_NAME,
        old_row
    );
    RETURN OLD;
END
$$;
REVOKE ALL ON FUNCTION keep_deleted_row() FROM PUBLIC;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON secret_changes
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER register_public_id AFTER INSERT ON secret_changes
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

-- A restore that was approved: the gateway's stored version and the approval are one transaction.
ALTER TABLE version_restores
    ADD COLUMN change_id   uuid,
    ADD COLUMN approved_by uuid REFERENCES users (id),
    ADD FOREIGN KEY (org_id, change_id) REFERENCES secret_changes (org_id, id) ON DELETE CASCADE;

-- Who may decide is told when a user asks, and the user who asked is told the answer: in the inbox and by email, for
-- new workspaces and existing ones. Replaces the defaults function from 0137, keeping every row it wrote.
CREATE OR REPLACE FUNCTION notification_defaults_for_org() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = public, pg_temp
    AS $$
BEGIN
    INSERT INTO notification_rules (org_id, kind, channel, audience, enabled)
        SELECT NEW.id, k.kind, c.channel, 'owner', c.channel = 'inbox'
        FROM (VALUES ('relay.denied'), ('git.denied'), ('grant.revoked'), ('agent.deleted'), ('agents.resumed'),
                     ('workspace.held'), ('workspace.released'), ('mcp.server_reconnected'))
            AS k (kind)
        CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
        ON CONFLICT (org_id, kind, channel) DO NOTHING;
    INSERT INTO notification_rules (org_id, kind, channel, audience, enabled)
        SELECT NEW.id, k.kind, c.channel, 'owner', c.channel IN ('inbox', 'email')
        FROM (VALUES ('honey.triggered'), ('agents.paused'), ('session.revoked'), ('auth.sign_in_pass.given'),
                     ('binding.pinned'), ('security.alert'), ('audit_stream.failing'), ('certificate.expiring'),
                     ('agent.quarantined'), ('mcp.server_needs_attention'), ('mcp.request_opened'),
                     ('mcp.request_decided'), ('agent.sign_in_ending'), ('agent.approval_requested'),
                     ('agent.approval_decided'), ('project.restored'), ('integration.sync_failing'),
                     ('lease.cleanup_failed'), ('secret.change_requested'), ('secret.change_decided'))
            AS k (kind)
        CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
        ON CONFLICT (org_id, kind, channel) DO NOTHING;
    INSERT INTO notification_cursors (org_id) VALUES (NEW.id) ON CONFLICT (org_id) DO NOTHING;
    RETURN NULL;
END
$$;

ALTER TABLE notification_rules NO FORCE ROW LEVEL SECURITY;
ALTER TABLE orgs NO FORCE ROW LEVEL SECURITY;
INSERT INTO notification_rules (org_id, kind, channel, audience, enabled)
    SELECT o.id, k.kind, c.channel, 'owner', c.channel IN ('inbox', 'email')
    FROM orgs o
    CROSS JOIN (VALUES ('secret.change_requested'), ('secret.change_decided')) AS k (kind)
    CROSS JOIN (VALUES ('inbox'), ('email'), ('slack')) AS c (channel)
    ON CONFLICT (org_id, kind, channel) DO NOTHING;
ALTER TABLE notification_rules FORCE ROW LEVEL SECURITY;
ALTER TABLE orgs FORCE ROW LEVEL SECURITY;

RESET ROLE;
