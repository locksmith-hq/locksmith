-- Locksmith Setup on the server (design: locksmith-roadmap docs/design/locksmith-setup-guide.md, SU-1, owner
-- 2026-12-13): the guided walkthrough's state, one row per user per workspace per track, so it follows a user to any
-- browser. Done-ness is never stored: it is read from what the workspace holds. A track is picked from the user's
-- role when read (`workspace` for owners and admins, `member`, `viewer`, `personal`), so nothing runs when a role
-- changes and progress on each track is kept.
--
-- These are a user's preferences, not audit events. A removed member's rows stay, so a member added back keeps their
-- progress.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE setup_progress (
    org_id          uuid        NOT NULL REFERENCES orgs (id),
    user_id         uuid        NOT NULL REFERENCES users (id),
    track           text        NOT NULL CHECK (track IN ('workspace', 'member', 'viewer', 'personal')),
    panel           text        NOT NULL DEFAULT 'open' CHECK (panel IN ('open', 'folded', 'off')),
    -- The chapter on screen, so a finished chapter stays until its user presses Continue.
    chapter         smallint    NOT NULL DEFAULT 0 CHECK (chapter BETWEEN 0 AND 15),
    -- Step ids already shown done (each tick animates once) and tours played to the end.
    celebrated      text[]      NOT NULL DEFAULT '{}'
                                CHECK (cardinality(celebrated) <= 64
                                       AND array_to_string(celebrated, ',') ~ '^([a-z][a-z0-9-]{0,31}(,[a-z][a-z0-9-]{0,31})*)?$'),
    tours           text[]      NOT NULL DEFAULT '{}'
                                CHECK (cardinality(tours) <= 64
                                       AND array_to_string(tours, ',') ~ '^([a-z][a-z0-9-]{0,31}(,[a-z][a-z0-9-]{0,31})*)?$'),
    -- The first time this user opened the audit log: the one personal step fact no other table holds.
    audit_opened_at timestamptz,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, user_id, track)
);

ALTER TABLE setup_progress ENABLE ROW LEVEL SECURITY;
ALTER TABLE setup_progress FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON setup_progress
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON setup_progress TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON setup_progress
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

RESET ROLE;
