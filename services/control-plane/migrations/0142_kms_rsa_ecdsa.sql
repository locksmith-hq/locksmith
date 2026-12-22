-- Two more kinds of signing key (crates/ls-kms): ECDSA P-256 and RSA 3072, for systems that check nothing newer.
--
-- An RSA key cannot be made from a version's 32-byte seed, so its private key is kept next to the wrapped seed,
-- encrypted under it (AES-256-GCM). Whoever cannot unwrap the seed, this database included, cannot open it.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE kms_keys DROP CONSTRAINT kms_keys_spec_check;
ALTER TABLE kms_keys ADD CONSTRAINT kms_keys_spec_check
    CHECK (spec IN ('aes-256-gcm', 'hmac-sha-256', 'x-wing', 'ml-dsa-65', 'ml-dsa-87', 'ed25519+ml-dsa-65', 'ed25519',
                    'ecdsa-p256', 'rsa-3072'));

-- `rsa-3072` only; empty for every other spec.
ALTER TABLE kms_key_versions ADD COLUMN sealed_private_key bytea;
