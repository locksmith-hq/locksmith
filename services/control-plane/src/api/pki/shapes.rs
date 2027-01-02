//! What the certificate routes take and answer.

use super::*;

/// A certificate authority. Its key is never here; its certificate is public.
#[derive(Debug, Serialize, ToSchema)]
pub struct Authority {
    #[schema(example = "ca_83nuRe423j3Xn4")]
    pub id: String,
    pub name: String,
    /// `root`, `intermediate` or `external` (an outside root certifies it).
    #[schema(example = "root")]
    pub kind: String,
    /// The authority that signed it (an intermediate).
    pub parent_id: Option<String>,
    /// `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `ml-dsa-65+ecdsa-p256` or `ecdsa-p256`.
    #[schema(example = "ml-dsa-65")]
    pub algorithm: String,
    /// Whether its signatures are post-quantum (every algorithm but `ecdsa-p256`).
    pub post_quantum: bool,
    /// `pending` (an external authority waiting for its certificate), `active` or `disabled`.
    #[schema(example = "active")]
    pub status: String,
    /// Its distinguished name, as in its certificate (or its request, while pending).
    pub subject: String,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub not_before: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub not_after: Option<OffsetDateTime>,
    /// How many intermediates may follow it; null is no limit.
    pub path_len: Option<i32>,
    /// The DNS names it may issue for (and every name under them). Empty: any name its own issuer allows.
    pub permitted_dns: Vec<String>,
    /// The DNS names it may never issue for.
    pub excluded_dns: Vec<String>,
    pub crl_url: Option<String>,
    /// For a turned-off intermediate: when it went on its parent's revocation list, and why.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub revoked_at: Option<OffsetDateTime>,
    pub revocation_reason: Option<String>,
    /// SHA-256 of its certificate, lower-case hex.
    pub fingerprint: Option<String>,
    /// Its certificate (PEM).
    pub certificate_pem: Option<String>,
    /// While pending: the certificate request for the outside root's owner to sign (PEM).
    pub request_pem: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AuthorityList {
    pub items: Vec<Authority>,
}

/// The parts of a distinguished name people fill in.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewSubject {
    #[schema(example = "Acme Root CA")]
    pub common_name: String,
    #[serde(default)]
    pub organization: Option<String>,
    #[serde(default)]
    pub organizational_unit: Option<String>,
    /// Two-letter country code.
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub locality: Option<String>,
}

impl NewSubject {
    /// The subject these fields name, the common name trimmed.
    pub fn subject(&self) -> Subject {
        Subject {
            common_name: self.common_name.trim().to_owned(),
            organization: self.organization.clone(),
            organizational_unit: self.organizational_unit.clone(),
            country: self.country.clone(),
            state: self.state.clone(),
            locality: self.locality.clone(),
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewAuthority {
    /// What the workspace calls it (1 to 100 characters, unique in the workspace).
    pub name: String,
    /// Default `ml-dsa-65`.
    #[serde(default)]
    pub algorithm: Option<String>,
    /// The authority that signs it: makes an intermediate. Without one, a root.
    #[serde(default)]
    pub parent_id: Option<String>,
    pub subject: NewSubject,
    /// Default 3650 for a root, 1825 for an intermediate (at most 25 and 10 years). An intermediate never outlives
    /// its parent.
    #[serde(default)]
    pub validity_days: Option<u32>,
    /// How many intermediates may follow it. Default: no limit for a root, 0 for an intermediate.
    #[serde(default)]
    pub path_len: Option<u8>,
    /// The DNS names it may issue for, and every name under them.
    #[serde(default)]
    pub permitted_dns: Vec<String>,
    #[serde(default)]
    pub excluded_dns: Vec<String>,
    /// Where relying parties will fetch its revocation list (you serve the file `GET .../crl` answers).
    #[serde(default)]
    pub crl_url: Option<String>,
}

/// The names a certificate is for.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct CertificateNames {
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default)]
    pub ip: Vec<String>,
    #[serde(default)]
    pub email: Vec<String>,
    #[serde(default)]
    pub uri: Vec<String>,
}

impl CertificateNames {
    pub(super) fn from_alt(a: &AltNames) -> Self {
        Self {
            dns: a.dns.clone(),
            ip: a.ip.iter().map(ToString::to_string).collect(),
            email: a.email.clone(),
            uri: a.uri.clone(),
        }
    }

    pub(super) fn to_alt(&self) -> Result<AltNames, ApiError> {
        let ip = self
            .ip
            .iter()
            .map(|i| i.trim().parse())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| {
                ApiError::validation("`names.ip` holds something that is not an IP address")
            })?;
        Ok(AltNames {
            dns: self.dns.clone(),
            ip,
            email: self.email.clone(),
            uri: self.uri.clone(),
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.dns.is_empty() && self.ip.is_empty() && self.email.is_empty() && self.uri.is_empty()
    }
}

/// A certificate an authority issued.
#[derive(Debug, Serialize, ToSchema)]
pub struct IssuedCertificate {
    #[schema(example = "crt_83nuRe423j3Xn4")]
    pub id: String,
    pub ca_id: String,
    /// Lower-case hex.
    pub serial: String,
    /// `server`, `client` or `server_client`.
    #[schema(example = "server")]
    pub profile: String,
    pub subject: String,
    pub common_name: Option<String>,
    pub names: CertificateNames,
    /// The certificate's key: `ml-dsa-65`, `ecdsa-p256`, `rsa-3072`, ...
    #[schema(example = "ml-dsa-65")]
    pub key_type: String,
    /// Whether its key is post-quantum.
    pub post_quantum: bool,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub not_before: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub not_after: OffsetDateTime,
    /// SHA-256 of the certificate, lower-case hex.
    pub fingerprint: String,
    /// `active`, `expired` or `revoked`.
    #[schema(example = "active")]
    pub state: String,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub revoked_at: Option<OffsetDateTime>,
    pub revocation_reason: Option<String>,
    /// The certificate (PEM).
    pub certificate_pem: String,
    /// The certificate followed by every authority above it, up to the root (PEM): what a server presents.
    pub chain_pem: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CertificateList {
    pub items: Vec<IssuedCertificate>,
    /// More exist than one answer lists (at most 500).
    pub truncated: bool,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CertificateFilter {
    /// Only this authority's certificates.
    pub ca_id: Option<String>,
    /// Only certificates that are not revoked and expire within this many days (expired ones included).
    pub expires_within_days: Option<u32>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewCertificate {
    /// The certificate request (PEM `CERTIFICATE REQUEST`), signed by the key the certificate is for.
    pub csr: String,
    /// `server` (default), `client` or `server_client`.
    #[serde(default)]
    pub profile: Option<String>,
    /// Default 90, at most 398. Never past the authority's own end.
    #[serde(default)]
    pub validity_days: Option<u32>,
    /// The names to put in the certificate. Default: the names the request asks for.
    #[serde(default)]
    pub names: Option<CertificateNames>,
}

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Revocation {
    /// `unspecified` (default), `key_compromise`, `ca_compromise`, `affiliation_changed`, `superseded`,
    /// `cessation_of_operation` or `privilege_withdrawn`.
    #[serde(default)]
    pub reason: Option<String>,
}
