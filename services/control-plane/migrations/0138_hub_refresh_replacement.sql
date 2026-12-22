-- Refresh tokens of authorized hub apps are replaced on every use (OWASP ASVS 5.0, 10.4.5). A replaced token that
-- comes back later means a copy is in someone else's hands, so every token of that sign-in stops.
--
-- * `sign_in_id`: the tokens that began with one code exchange share it. One connection can have several, when the
--   same app is authorized on two machines, and only the one whose token was reused ends. NULL on a token from before
--   this change: its own `id` stands in.
-- * `replaced_at`: when a refresh token was exchanged for the next one. NULL: the newest.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE hub_connection_tokens ADD COLUMN sign_in_id uuid;
ALTER TABLE hub_connection_tokens ADD COLUMN replaced_at timestamptz;

CREATE INDEX hub_connection_tokens_connection ON hub_connection_tokens (org_id, connection_id);

RESET ROLE;
