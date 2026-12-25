-- Reading secrets with a service account's API key (locksmith-roadmap docs/design/ci-and-terminal-secrets.md, CT-4).
--
-- A key trades itself for a 15-minute token that reads what the account was given. In production environments only when
-- whoever made the key said so, because a copied key works anywhere. It is set when the key is made and never changes.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE api_keys
    ADD COLUMN reads_production boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT api_keys_only_accounts_read CHECK (NOT reads_production OR service_account_id IS NOT NULL);

RESET ROLE;
