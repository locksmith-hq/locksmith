-- Certificates: a workspace runs its own post-quantum certificate authorities.
--
-- * `certificate_authorities`: a root (it signed itself), an intermediate (a root or another intermediate of the
--   workspace signed it) or an authority an outside root certifies (`external`). The key is never here: the core
--   made it from a 32-byte master seed and wrapped the seed with the KMS under `(org, id, 4294967295, dek-wrap)`
--   (`wrapped_key`); only the gateway can unwrap it, and only the gateway signs with it after the root. `certificate`
--   is the authority's own certificate and `chain` the certificates above it up to the root, nearest first, so the
--   gateway reads one row. An external authority stays `pending` (no certificate yet, `request` holds the certificate
--   request its key signed) until someone gives it the certificate the outside root signed.
-- * `certificates`: what an authority issued: the certificate as signed, and what the lists show. No private key:
--   whoever asked for a certificate sent a certificate request and kept their key.
-- * `certificate_issuances`: what the gateway is asked to sign. The control plane checks a request, writes it here
--   and calls the gateway with its id only; the gateway reads it back (`GET /internal/v1/pki/issuances/{id}`) for a
--   minute and once, signs, and the control plane stores the answer. `spec` is the certificate's template or the revocation
--   list's contents (`ls_pki::wire`), never a key.
SET LOCAL ROLE locksmith_owner;

CREATE TABLE certificate_authorities (
    id               uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id        text        NOT NULL DEFAULT new_public_id('ca') CHECK (public_id ~ '^ca_[A-Za-z0-9]{14}$'),
    org_id           uuid        NOT NULL REFERENCES orgs (id),
    name             text        NOT NULL CHECK (btrim(name) <> '' AND length(name) <= 100),
    parent_id        uuid,
    external         boolean     NOT NULL DEFAULT false,
    algorithm        text        NOT NULL CHECK (algorithm IN
                         ('ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87', 'ml-dsa-65+ecdsa-p256', 'ecdsa-p256')),
    status           text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'disabled')),
    public_key       bytea       NOT NULL CHECK (octet_length(public_key) BETWEEN 32 AND 4096),
    wrapped_key      bytea       NOT NULL CHECK (octet_length(wrapped_key) BETWEEN 21 AND 1044),
    wrap_key_id      text        NOT NULL CHECK (btrim(wrap_key_id) <> '' AND length(wrap_key_id) <= 200),
    certificate      bytea       CHECK (octet_length(certificate) <= 65536),
    chain            bytea[]     NOT NULL DEFAULT '{}',
    request          bytea       CHECK (octet_length(request) <= 65536),
    subject          text        NOT NULL DEFAULT '' CHECK (length(subject) <= 1024),
    not_before       timestamptz,
    not_after        timestamptz,
    path_len         integer     CHECK (path_len BETWEEN 0 AND 10),
    name_constraints jsonb       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(name_constraints) = 'object'),
    -- Where relying parties fetch this authority's revocation list: written into every certificate it issues.
    crl_url          text        CHECK (crl_url ~ '^https?://' AND length(crl_url) <= 2048),
    -- The revocation list as last signed, and its number (every new list takes the next).
    crl_number       bigint      NOT NULL DEFAULT 0 CHECK (crl_number >= 0),
    crl              bytea       CHECK (octet_length(crl) <= 8388608),
    crl_next_update  timestamptz,
    -- An intermediate turned off goes on its parent's revocation list.
    revoked_at        timestamptz,
    revocation_reason text        CHECK (revocation_reason IN ('unspecified', 'key_compromise', 'ca_compromise',
                          'affiliation_changed', 'superseded', 'cessation_of_operation', 'privilege_withdrawn')),
    created_by       uuid,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    UNIQUE (org_id, name),
    FOREIGN KEY (org_id, parent_id) REFERENCES certificate_authorities (org_id, id),
    CHECK (status = 'pending' OR certificate IS NOT NULL),
    CHECK (NOT (external AND parent_id IS NOT NULL)),
    CHECK ((revoked_at IS NULL) = (revocation_reason IS NULL)),
    CHECK (revoked_at IS NULL OR (parent_id IS NOT NULL AND status = 'disabled'))
);
CREATE INDEX certificate_authorities_parent_idx ON certificate_authorities (org_id, parent_id);
CREATE UNIQUE INDEX certificate_authorities_public_id_key ON certificate_authorities (public_id);

CREATE TABLE certificates (
    id                uuid        PRIMARY KEY DEFAULT uuidv7(),
    public_id         text        NOT NULL DEFAULT new_public_id('crt') CHECK (public_id ~ '^crt_[A-Za-z0-9]{14}$'),
    org_id            uuid        NOT NULL REFERENCES orgs (id),
    ca_id             uuid        NOT NULL,
    serial            text        NOT NULL CHECK (serial ~ '^[0-9a-f]{2,40}$'),
    profile           text        NOT NULL CHECK (profile IN ('server', 'client', 'server_client')),
    subject           text        NOT NULL CHECK (length(subject) <= 1024),
    common_name       text        CHECK (length(common_name) <= 256),
    alt_names         jsonb       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(alt_names) = 'object'),
    key_type          text        NOT NULL CHECK (key_type ~ '^[a-z0-9-]{1,40}$'),
    not_before        timestamptz NOT NULL,
    not_after         timestamptz NOT NULL CHECK (not_after > not_before),
    der               bytea       NOT NULL CHECK (octet_length(der) <= 65536),
    fingerprint       text        NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    revoked_at        timestamptz,
    revocation_reason text        CHECK (revocation_reason ~ '^[a-z_]{1,40}$'),
    created_by        uuid,
    created_at        timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (org_id, ca_id) REFERENCES certificate_authorities (org_id, id),
    UNIQUE (org_id, ca_id, serial),
    CHECK ((revoked_at IS NULL) = (revocation_reason IS NULL))
);
CREATE INDEX certificates_ca_idx ON certificates (org_id, ca_id, created_at DESC);
CREATE INDEX certificates_expiry_idx ON certificates (org_id, not_after) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX certificates_public_id_key ON certificates (public_id);

CREATE TABLE certificate_issuances (
    id           uuid        PRIMARY KEY DEFAULT uuidv7(),
    org_id       uuid        NOT NULL REFERENCES orgs (id),
    ca_id        uuid        NOT NULL,
    kind         text        NOT NULL CHECK (kind IN ('certificate', 'crl')),
    spec         jsonb       NOT NULL CHECK (jsonb_typeof(spec) = 'object'),
    created_at   timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz,
    FOREIGN KEY (org_id, ca_id) REFERENCES certificate_authorities (org_id, id)
);
CREATE INDEX certificate_issuances_ca_idx ON certificate_issuances (org_id, ca_id);

ALTER TABLE certificate_authorities ENABLE ROW LEVEL SECURITY;
ALTER TABLE certificate_authorities FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON certificate_authorities
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON certificate_authorities TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON certificate_authorities
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER register_public_id AFTER INSERT ON certificate_authorities
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

ALTER TABLE certificates ENABLE ROW LEVEL SECURITY;
ALTER TABLE certificates FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON certificates
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON certificates TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON certificates
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();
CREATE TRIGGER register_public_id AFTER INSERT ON certificates
    FOR EACH ROW EXECUTE FUNCTION register_public_id();

ALTER TABLE certificate_issuances ENABLE ROW LEVEL SECURITY;
ALTER TABLE certificate_issuances FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON certificate_issuances
    USING (org_id = current_org_id())
    WITH CHECK (org_id = current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON certificate_issuances TO locksmith_app;
CREATE TRIGGER keep_deleted_row BEFORE DELETE ON certificate_issuances
    FOR EACH ROW EXECUTE FUNCTION keep_deleted_row();

-- The paid certificate features: alerts before certificates expire (Team), and authorities an outside root
-- certifies (Enterprise).
UPDATE plans SET features = array_append(features, 'certificate_alerts'), updated_at = now()
 WHERE id IN ('team', 'enterprise') AND NOT ('certificate_alerts' = ANY (features));
UPDATE plans SET features = array_append(features, 'external_certificate_authority'), updated_at = now()
 WHERE id = 'enterprise' AND NOT ('external_certificate_authority' = ANY (features));

RESET ROLE;
