-- Announcements: notes from whoever runs this Locksmith (on Locksmith Cloud, its owner) to every user, such as a
-- new feature or planned maintenance. The console shows them behind the megaphone in its top bar.
--
-- * `announcements`: one row per note. It is for everyone, like the plan catalog (0042), so it has no org and its
--   policy is not by org. `plans` names who sees it by their workspace's plan (`free`, `team`, `enterprise`); empty
--   is everyone. It shows from `publish_at` until `expires_at` (none: until it is removed).
--   Only an operator writes them (Locksmith Cloud's operator routes); a user only reads.
-- * `users.announcements_seen_at`: when the user last opened the list. Anything published after it is new to them.
--
-- Nothing is deleted for real (0028): the table has no org for `keep_deleted_row`, so removing an announcement sets
-- `deleted_at` (like orgs, 0027) and the row stays. The app role has no DELETE.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE announcements (
    id         uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    title      text        NOT NULL CHECK (btrim(title) = title AND title <> '' AND char_length(title) <= 120),
    body       text        NOT NULL DEFAULT '' CHECK (char_length(body) <= 2000),
    -- An optional "Learn more" link: https only, so a console can show it as a plain link.
    link_url   text        CHECK (link_url IS NULL OR (link_url ~ '^https://[^\s]+$' AND length(link_url) <= 2048)),
    link_label text        CHECK (
        link_label IS NULL
        OR (link_url IS NOT NULL AND btrim(link_label) = link_label AND link_label <> ''
            AND char_length(link_label) <= 40)
    ),
    plans      text[]      NOT NULL DEFAULT '{}',
    publish_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz CHECK (expires_at IS NULL OR expires_at > publish_at),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz
);

-- What a console reads: the live ones, newest first.
CREATE INDEX announcements_live_idx ON announcements (publish_at DESC) WHERE deleted_at IS NULL;

ALTER TABLE announcements ENABLE ROW LEVEL SECURITY;
ALTER TABLE announcements FORCE ROW LEVEL SECURITY;
CREATE POLICY catalog ON announcements USING (true) WITH CHECK (true);

GRANT SELECT, INSERT ON announcements TO locksmith_app;
GRANT UPDATE (title, body, link_url, link_label, plans, publish_at, expires_at, updated_at, deleted_at)
    ON announcements TO locksmith_app;

ALTER TABLE users ADD COLUMN announcements_seen_at timestamptz;
-- Writes still follow `tenant_isolation`: a user updates only their own row, signed in as it.
GRANT UPDATE (announcements_seen_at) ON users TO locksmith_app;

RESET ROLE;
