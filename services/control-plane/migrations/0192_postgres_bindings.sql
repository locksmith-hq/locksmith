-- PostgreSQL databases agents query without the password: a binding names the server, the database and its user. Nothing in
-- it is secret; the password is the secret it names.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE gateway_binding_defs DROP CONSTRAINT gateway_binding_defs_kind_check;
ALTER TABLE gateway_binding_defs ADD CONSTRAINT gateway_binding_defs_kind_check
    CHECK (kind IN ('http', 'git', 'aws', 'gcp', 'ssh', 'pg'));

RESET ROLE;
