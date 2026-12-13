-- What an invite gives on day one besides its workspace role (bulk invite, owner 2026-12-13; design
-- locksmith-roadmap docs/design/invites.md IV-3, IV-7): the groups the invited user joins and their role on single
-- projects. Kept on the invite as internal ids:
--   {"groups": ["<group uuid>", ...], "projects": [{"project": "<project uuid>", "role": "admin|developer|viewer"}, ...]}
-- The open build stores nothing here (it gives every member every project); a paid build's project access source
-- applies it when the invite is accepted, skipping a group or project deleted since. Written once, with the invite.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE invites
    ADD COLUMN access jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(access) = 'object' AND pg_column_size(access) <= 16384);
