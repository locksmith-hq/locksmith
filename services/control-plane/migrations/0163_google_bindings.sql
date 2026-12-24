-- Google Cloud bindings (roadmap docs/design/keyless-cloud-access.md, K3): a cloud role an agent's Google Cloud calls are
-- signed in with. Its spec names the customer's workload identity provider and service account; nothing in it is secret.
SET LOCAL ROLE locksmith_owner;

ALTER TABLE gateway_binding_defs DROP CONSTRAINT gateway_binding_defs_kind_check;
ALTER TABLE gateway_binding_defs ADD CONSTRAINT gateway_binding_defs_kind_check
    CHECK (kind IN ('http', 'git', 'aws', 'gcp'));

RESET ROLE;
