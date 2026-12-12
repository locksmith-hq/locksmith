-- Single sign-on seam (locksmith-roadmap docs/design/sso-scim-audit-streaming.md, slice E0, decision SO-4): a user
-- whose email a workspace's own connection vouched for, on a domain that workspace has not proved, is not a target
-- of linking by email. Without this, a connection that asserts someone else's address before they sign up would
-- create a row that the real person's later sign-in joins (a personal workspace co-owned by the connection's
-- identity), and that row could accept invites sent to the address.
--
-- * `users.links_by_email`: false for such a user. Linking a new identity into an existing personal workspace, and
--   accepting an invite by email, look only at users where it is true. Set once, at the first sign-in, by the
--   installed sign-in policy; the open build always sets true, so nothing changes there.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE users ADD COLUMN links_by_email boolean NOT NULL DEFAULT true;

DROP INDEX users_verified_email_idx;
CREATE INDEX users_verified_email_idx ON users (lower(email)) WHERE email_verified AND links_by_email;

RESET ROLE;
