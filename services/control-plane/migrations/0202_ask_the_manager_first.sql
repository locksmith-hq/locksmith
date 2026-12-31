-- Who is asked first (access requests, part 6): where the build knows who a user reports to, a request goes to that
-- user's manager, when they may give the access (`api/access_requests.rs`, `Me::gives_as_manager`). Everyone else who
-- may answer is asked when the manager has not answered for four hours, or leaves the workspace.
--
-- These columns say who was told and when. Who may answer is worked out each time, never read from here.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE access_requests
    ADD COLUMN asked_first uuid REFERENCES users (id),
    -- When the others are asked too. Empty once they were, and when nobody was asked before them.
    ADD COLUMN ask_others_at timestamptz,
    ADD CONSTRAINT access_requests_asked_first CHECK (ask_others_at IS NULL OR asked_first IS NOT NULL),
    ADD CONSTRAINT access_requests_not_asked_oneself CHECK (asked_first <> user_id),
    DROP CONSTRAINT access_requests_basis_check,
    ADD CONSTRAINT access_requests_basis_check
        CHECK (basis IN ('own_agent', 'manager', 'project_admin', 'steward', 'owner'));
CREATE INDEX access_requests_ask_others_idx ON access_requests (org_id, ask_others_at)
    WHERE state = 'open' AND ask_others_at IS NOT NULL;
GRANT UPDATE (asked_first, ask_others_at) ON access_requests TO locksmith_app;

RESET ROLE;
