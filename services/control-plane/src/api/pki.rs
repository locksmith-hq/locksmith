//! Certificates: a workspace's own certificate authorities, post-quantum by default.
//!
//! - An authority is a root (it signs itself), an intermediate (a root or another intermediate of the workspace
//!   signs it) or, on a paid plan, an authority an outside root certifies (the routes live in the paid build; the
//!   mechanics are here: [`make_external`], [`activate_external`]). Every key is ML-DSA-65 unless asked otherwise:
//!   ML-DSA-44 or ML-DSA-87, composite ML-DSA-65 + ECDSA P-256 for a migration, or plain ECDSA P-256 for clients
//!   that cannot read post-quantum signatures yet.
//! - Keys never reach this API ([`crate::pki`]): the core makes them and signs roots; the gateway signs everything
//!   else after reading the issuance back from this API ([`issuance`]).
//! - A certificate is issued from a certificate request (CSR): whoever asks keeps their private key. This API checks
//!   the request's signature, builds the certificate's template, checks it against the chain the way the gateway
//!   will ([`ls_pki::cert::check`]), and checks the gateway's answer before it stores it.
//! - Revoking a certificate puts it on the authority's next revocation list; the list is signed again at once, and
//!   whenever it is fetched within a day of its next update.
//! - Workspace owners and admins make, turn off and issue; every member reads.
//!
//! The ledger gets `certificate_authority.created`, `.activated`, `.disabled`, `certificate.issued` and
//! `certificate.revoked`: ids, serials and algorithms, never a name or a key.

use std::time::SystemTime;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use ls_pki::Algorithm;
use ls_pki::cert::{self, Certificate, Profile, Template};
use ls_pki::crl::Reason;
use ls_pki::csr::Csr;
use ls_pki::name::{AltNames, DnsConstraints, Subject};
use ls_pki::wire::{
    self, CertificateSpec, CrlSpec, Issuance, IssuingCa, ProvisionRequest, RequestSpec,
    RevokedSpec, RootSpec,
};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{CreateErrors, InternalReadErrors, ListErrors, ReadErrors, WriteErrors};
use super::{created, utc};
use crate::app::AppState;
use crate::audit::{self, AuthorityFacts};
use crate::auth::{OrgBinding, ServiceOrgBinding};
use crate::db::sql::{self, PgConnection, PgRow, Row};
use crate::pki::{self as clients, PkiError};
use crate::problem::{ApiError, Kind};
use crate::public_id::Kind as Pid;

/// The uuid of the row a public id names, in the caller's workspace (`404` otherwise).
async fn resolve(
    state: &AppState,
    org: OrgBinding,
    kind: Pid,
    public: &str,
) -> Result<Uuid, ApiError> {
    let public = public.to_owned();
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { kind.resolve(c, &public).await })
        })
        .await
}

/// How long a root, an intermediate and a leaf live unless asked otherwise.
const DEFAULT_ROOT_DAYS: u32 = 10 * 365;
const DEFAULT_INTERMEDIATE_DAYS: u32 = 5 * 365;
const DEFAULT_LEAF_DAYS: u32 = 90;
/// A revocation list is good for a week and signed again when it has less than a day left.
const CRL_DAYS: i64 = 7;
const CRL_REFRESH_SECS: i64 = 86_400;
/// How long the gateway has to read an issuance back.
const ISSUANCE_WINDOW_SECS: f64 = 60.0;
/// Clock skew: a new certificate is valid from a minute ago.
const BACKDATE_SECS: i64 = 60;
const MAX_NAME_CHARS: usize = 100;
/// The most intermediates an authority may allow below it (the table's own limit).
const MAX_PATH_LEN: u8 = 10;
const MAX_LIST: i64 = 500;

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
    fn subject(&self) -> Subject {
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
    fn from_alt(a: &AltNames) -> Self {
        Self {
            dns: a.dns.clone(),
            ip: a.ip.iter().map(ToString::to_string).collect(),
            email: a.email.clone(),
            uri: a.uri.clone(),
        }
    }

    fn to_alt(&self) -> Result<AltNames, ApiError> {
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

    fn is_empty(&self) -> bool {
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

/// [`OrgBinding::manages_workspace`], answered with this API's own refusal.
fn require_manager(org: &OrgBinding) -> Result<(), ApiError> {
    if org.manages_workspace() {
        Ok(())
    } else {
        Err(ApiError::new(
            Kind::PolicyDenied,
            "Only workspace owners and admins manage certificate authorities and issue certificates.",
        ))
    }
}

fn invalid(e: ls_pki::Error) -> ApiError {
    match e {
        ls_pki::Error::Invalid(why) => ApiError::validation(why),
        ls_pki::Error::NotPermitted(why) => ApiError::validation(format!("not permitted: {why}")),
        other => ApiError::validation(other.to_string()),
    }
}

fn unavailable(e: PkiError) -> ApiError {
    tracing::warn!(reason = e.reason(), "certificate authority service failed");
    ApiError::new(
        Kind::Unavailable,
        "The key service could not do this just now. Nothing was made; try again.",
    )
}

fn ca_keys(state: &AppState) -> Result<std::sync::Arc<dyn clients::CaKeySource>, ApiError> {
    state.ca_keys().cloned().ok_or_else(|| {
        ApiError::new(
            Kind::Unavailable,
            "Making a certificate authority needs the core, and this server is not connected to one.",
        )
    })
}

fn ca_signer(state: &AppState) -> Result<std::sync::Arc<dyn clients::CaSigner>, ApiError> {
    state.ca_signer().cloned().ok_or_else(|| {
        ApiError::new(
            Kind::Unavailable,
            "Signing needs the gateway, and this server is not connected to one.",
        )
    })
}

fn algorithm(input: Option<&str>) -> Result<Algorithm, ApiError> {
    match input {
        None => Ok(Algorithm::default()),
        Some(a) => Algorithm::from_key(a.trim()).ok_or_else(|| {
            ApiError::validation(
                "`algorithm` must be ml-dsa-44, ml-dsa-65, ml-dsa-87, ml-dsa-65+ecdsa-p256 or ecdsa-p256",
            )
        }),
    }
}

fn check_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty()
        || name.chars().count() > MAX_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        return Err(ApiError::validation("`name` must be 1 to 100 characters"));
    }
    Ok(name.to_owned())
}

fn days(n: u32) -> Duration {
    Duration::days(i64::from(n))
}

fn system(t: OffsetDateTime) -> SystemTime {
    SystemTime::from(t)
}

// ---------------------------------------------------------------------------------------------------------------
// Rows.

macro_rules! ca_cols {
    () => {
        "id, public_id, (SELECT p.public_id FROM certificate_authorities p \
         WHERE p.org_id = certificate_authorities.org_id AND p.id = certificate_authorities.parent_id) AS parent_public_id, \
         name, parent_id, external, algorithm, status, certificate, request, chain, subject, not_before, \
         not_after, path_len, name_constraints::text AS name_constraints, crl_url, revoked_at, revocation_reason, created_at"
    };
}

fn authority_of(r: &PgRow) -> Result<Authority, ApiError> {
    let alg: String = r.try_get("algorithm")?;
    let parent_id: Option<String> = r.try_get("parent_public_id")?;
    let external: bool = r.try_get("external")?;
    let certificate: Option<Vec<u8>> = r.try_get("certificate")?;
    let request: Option<Vec<u8>> = r.try_get("request")?;
    let constraints: DnsConstraints =
        serde_json::from_str(&r.try_get::<String, _>("name_constraints")?).unwrap_or_default();
    let cert = certificate
        .as_deref()
        .map(Certificate::from_der)
        .transpose()
        .map_err(|_| ApiError::new(Kind::Internal, "a stored certificate does not parse"))?;
    let status: String = r.try_get("status")?;
    Ok(Authority {
        id: r.try_get("public_id")?,
        name: r.try_get("name")?,
        kind: if external {
            "external"
        } else if parent_id.is_some() {
            "intermediate"
        } else {
            "root"
        }
        .to_owned(),
        parent_id,
        post_quantum: Algorithm::from_key(&alg).is_some_and(Algorithm::is_post_quantum),
        algorithm: alg,
        subject: r.try_get("subject")?,
        not_before: r
            .try_get::<Option<OffsetDateTime>, _>("not_before")?
            .map(|t| t.to_offset(time::UtcOffset::UTC)),
        not_after: r
            .try_get::<Option<OffsetDateTime>, _>("not_after")?
            .map(|t| t.to_offset(time::UtcOffset::UTC)),
        path_len: r.try_get("path_len")?,
        permitted_dns: constraints.permitted,
        excluded_dns: constraints.excluded,
        crl_url: r.try_get("crl_url")?,
        revoked_at: r
            .try_get::<Option<OffsetDateTime>, _>("revoked_at")?
            .map(|t| t.to_offset(time::UtcOffset::UTC)),
        revocation_reason: r.try_get("revocation_reason")?,
        fingerprint: cert.as_ref().map(Certificate::fingerprint_sha256),
        certificate_pem: cert.as_ref().map(Certificate::to_pem),
        request_pem: match (status.as_str(), request) {
            ("pending", Some(der)) => Some(ls_pki::pem::encode("CERTIFICATE REQUEST", &der)),
            _ => None,
        },
        status,
        created_at: utc(r, "created_at")?,
    })
}

async fn read_authority(c: &mut PgConnection, id: Uuid) -> Result<Authority, ApiError> {
    let row = sql::query(concat!(
        "SELECT ",
        ca_cols!(),
        " FROM certificate_authorities WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(&mut *c)
    .await?
    .ok_or_else(ApiError::not_found)?;
    authority_of(&row)
}

/// An authority that can sign: its algorithm, wrapped key, and its chain (its own certificate first).
struct Signing {
    status: String,
    chain: Vec<Certificate>,
    path_len: Option<i32>,
    not_after: Option<OffsetDateTime>,
    crl_url: Option<String>,
}

fn signing_of(r: &PgRow) -> Result<Option<Signing>, ApiError> {
    let Some(own) = r.try_get::<Option<Vec<u8>>, _>("certificate")? else {
        return Ok(None);
    };
    let above: Vec<Vec<u8>> = r.try_get("chain")?;
    let chain = std::iter::once(own)
        .chain(above)
        .map(|d| Certificate::from_der(&d))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ApiError::new(Kind::Internal, "a stored certificate does not parse"))?;
    Ok(Some(Signing {
        status: r.try_get("status")?,
        chain,
        path_len: r.try_get("path_len")?,
        not_after: r.try_get("not_after")?,
        crl_url: r.try_get("crl_url")?,
    }))
}

async fn read_signing(c: &mut PgConnection, id: Uuid, lock: bool) -> Result<Signing, ApiError> {
    let q = if lock {
        "SELECT status, certificate, chain, path_len, not_after, crl_url \
         FROM certificate_authorities WHERE id = $1 FOR UPDATE"
    } else {
        "SELECT status, certificate, chain, path_len, not_after, crl_url \
         FROM certificate_authorities WHERE id = $1"
    };
    let row = sql::query(q)
        .bind(id)
        .fetch_optional(&mut *c)
        .await?
        .ok_or_else(ApiError::not_found)?;
    signing_of(&row)?.ok_or_else(|| ApiError::conflict("this authority has no certificate yet"))
}

async fn insert_issuance(
    c: &mut PgConnection,
    org_id: Uuid,
    ca_id: Uuid,
    kind: &str,
    spec: &impl Serialize,
) -> Result<Uuid, ApiError> {
    let spec = serde_json::to_string(spec).map_err(|_| ApiError::new(Kind::Internal, "spec"))?;
    Ok(sql::query_scalar(
        "INSERT INTO certificate_issuances (org_id, ca_id, kind, spec) VALUES ($1, $2, $3, $4::text::jsonb) RETURNING id",
    )
    .bind(org_id)
    .bind(ca_id)
    .bind(kind)
    .bind(spec)
    .fetch_one(&mut *c)
    .await?)
}

// ---------------------------------------------------------------------------------------------------------------
// Authorities.

#[utoipa::path(
    get,
    path = "/v1/pki/authorities",
    operation_id = "list_certificate_authorities",
    tag = "certificates",
    summary = "The workspace's certificate authorities",
    responses((status = 200, description = "Oldest first", body = AuthorityList), ListErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_authorities(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<AuthorityList>, ApiError> {
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows = sql::query(concat!(
                    "SELECT ",
                    ca_cols!(),
                    " FROM certificate_authorities ORDER BY created_at LIMIT $1"
                ))
                .bind(MAX_LIST)
                .fetch_all(&mut *c)
                .await?;
                rows.iter().map(authority_of).collect::<Result<Vec<_>, _>>()
            })
        })
        .await?;
    Ok(Json(AuthorityList { items }))
}

#[utoipa::path(
    get,
    path = "/v1/pki/authorities/{ca_id}",
    operation_id = "get_certificate_authority",
    tag = "certificates",
    summary = "One certificate authority, with its certificate",
    params(("ca_id" = String, Path, description = "Authority id (`ca_...`)")),
    responses((status = 200, description = "The authority", body = Authority), ReadErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_authority(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(ca_id_ref): ApiPath<String>,
) -> Result<Json<Authority>, ApiError> {
    let ca_id = resolve(&state, org, Pid::CertificateAuthority, &ca_id_ref).await?;
    let a = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { read_authority(c, ca_id).await })
        })
        .await?;
    Ok(Json(a))
}

#[utoipa::path(
    post,
    path = "/v1/pki/authorities",
    operation_id = "create_certificate_authority",
    tag = "certificates",
    summary = "Make a root (no parent) or an intermediate (a parent signs it). Workspace owners and admins.",
    request_body = NewAuthority,
    responses(
        (status = 201, description = "Made and active", body = Authority),
        (status = 503, description = "The core or the gateway is not reachable; nothing was made"),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create_authority(
    State(state): State<AppState>,
    org: OrgBinding,
    input: Result<ApiJson<NewAuthority>, ApiError>,
) -> Result<Response, ApiError> {
    require_manager(&org)?;
    let ApiJson(input) = input?;
    let name = check_name(&input.name)?;
    let alg = algorithm(input.algorithm.as_deref())?;
    let subject = input.subject.subject();
    subject.to_name().map_err(invalid)?;
    let constraints = DnsConstraints {
        permitted: input.permitted_dns.clone(),
        excluded: input.excluded_dns.clone(),
    }
    .normalized()
    .map_err(invalid)?;
    if let Some(url) = &input.crl_url
        && !(url.starts_with("http://") || url.starts_with("https://"))
    {
        return Err(ApiError::validation(
            "`crl_url` must be an http or https URL",
        ));
    }
    if input.path_len.is_some_and(|n| n > MAX_PATH_LEN) {
        return Err(ApiError::validation("`path_len` must be between 0 and 10"));
    }
    let keys = ca_keys(&state)?;
    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .unwrap_or_else(|_| OffsetDateTime::now_utc());
    let not_before = now - Duration::seconds(BACKDATE_SECS);
    let ca_id = Uuid::now_v7();
    let org_id = org.org_id;
    let actor = org.actor();
    let user = org.user;

    // The name is free (checked again when the row goes in).
    let taken: bool = state
        .db()
        .with_org(org, {
            let name = name.clone();
            move |c| {
                Box::pin(async move {
                    sql::query_scalar(
                        "SELECT EXISTS (SELECT 1 FROM certificate_authorities WHERE name = $1)",
                    )
                    .bind(name)
                    .fetch_one(c)
                    .await
                })
            }
        })
        .await?;
    if taken {
        return Err(ApiError::conflict(
            "an authority with that name already exists",
        ));
    }

    let parent_id = match input.parent_id.as_deref() {
        Some(p) => Some(resolve(&state, org, Pid::CertificateAuthority, p).await?),
        None => None,
    };
    let Some(parent_id) = parent_id else {
        // A root: the core makes the key and signs the root's certificate with it.
        let lifetime = days(input.validity_days.unwrap_or(DEFAULT_ROOT_DAYS));
        let request = ProvisionRequest {
            org_id,
            ca_id,
            algorithm: alg,
            self_sign: Some(RootSpec {
                subject,
                not_before: not_before.unix_timestamp(),
                not_after: (not_before + lifetime).unix_timestamp(),
                path_len: input.path_len,
                name_constraints: constraints.clone(),
                crl_url: input.crl_url.clone(),
            }),
            request: None,
        };
        // The template the core will sign, checked here first so a refusal says why.
        let probe = request
            .self_sign
            .as_ref()
            .map(|r| (r.not_before, r.not_after));
        if let Some((nb, na)) = probe
            && Duration::seconds(na - nb)
                > Duration::try_from(cert::MAX_ROOT_LIFETIME).unwrap_or(Duration::MAX)
        {
            return Err(ApiError::validation("a root lives at most 25 years"));
        }
        let answer = keys.provision(request.clone()).await.map_err(|e| match e {
            PkiError::Refused => ApiError::validation("the core refused this authority's details"),
            e => unavailable(e),
        })?;
        let key = clients::checked(&request, answer).map_err(unavailable)?;
        let cert = key
            .certificate
            .clone()
            .ok_or_else(|| unavailable(PkiError::Malformed))?;
        let a = state
            .db()
            .with_org(org, move |c| {
                Box::pin(async move {
                    insert_authority(
                        c,
                        user,
                        org_id,
                        ca_id,
                        &name,
                        None,
                        alg,
                        &key,
                        Some(&cert),
                        &[],
                        &constraints,
                        input.path_len,
                        input.crl_url.as_deref(),
                    )
                    .await?;
                    let facts = AuthorityFacts {
                        org_id,
                        ca_id,
                        parent_id: None,
                        algorithm: alg,
                    };
                    audit::append(c, org_id, &audit::authority_created(actor, &facts)).await?;
                    read_authority(c, ca_id).await
                })
            })
            .await?;
        return Ok(created(format!("/v1/pki/authorities/{}", a.id), a));
    };

    // An intermediate: the core makes the key, the parent signs it at the gateway.
    let signer = ca_signer(&state)?;
    let parent = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { read_signing(c, parent_id, false).await })
        })
        .await?;
    if parent.status != "active" {
        return Err(ApiError::conflict("the parent authority is not active"));
    }
    if parent.path_len == Some(0) {
        return Err(ApiError::validation(
            "the parent authority may not sign another authority (its path length is 0)",
        ));
    }
    let not_before = not_before.max(OffsetDateTime::from(parent.chain[0].validity().0));
    let mut not_after = not_before + days(input.validity_days.unwrap_or(DEFAULT_INTERMEDIATE_DAYS));
    if input.validity_days.is_none()
        && let Some(end) = parent.not_after
    {
        not_after = not_after.min(end);
    }
    let path_len = input.path_len.or(Some(0));
    let request = ProvisionRequest {
        org_id,
        ca_id,
        algorithm: alg,
        self_sign: None,
        request: None,
    };
    let answer = keys.provision(request.clone()).await.map_err(|e| match e {
        PkiError::Refused => ApiError::validation("the core refused this authority's details"),
        e => unavailable(e),
    })?;
    let key = clients::checked(&request, answer).map_err(unavailable)?;
    use der::Decode as _;
    let spki = spki::SubjectPublicKeyInfoOwned::from_der(&key.public_key)
        .map_err(|_| unavailable(PkiError::Malformed))?;
    let template = Template {
        profile: Profile::Intermediate,
        subject: subject.to_name().map_err(invalid)?,
        public_key: spki.clone(),
        alt_names: AltNames::default(),
        not_before: system(not_before),
        not_after: system(not_after),
        path_len,
        name_constraints: constraints.clone(),
        crl_url: parent.crl_url.clone(),
    };
    cert::check(&template, &parent.chain).map_err(invalid)?;
    let spec = CertificateSpec::from_template(&template).map_err(invalid)?;
    let parent_chain: Vec<Vec<u8>> = parent.chain.iter().map(|c| c.der().to_vec()).collect();
    let issuance = state
        .db()
        .with_org(org, {
            let name = name.clone();
            let key = key.clone();
            let constraints = constraints.clone();
            let crl_url = input.crl_url.clone();
            move |c| {
                Box::pin(async move {
                    // Pending until the parent's signature is back.
                    insert_authority(
                        c,
                        user,
                        org_id,
                        ca_id,
                        &name,
                        Some(parent_id),
                        alg,
                        &key,
                        None,
                        &parent_chain,
                        &constraints,
                        path_len,
                        crl_url.as_deref(),
                    )
                    .await?;
                    insert_issuance(c, org_id, parent_id, "certificate", &spec).await
                })
            }
        })
        .await?;
    let signed = signer.sign(org_id, issuance).await;
    let checked = signed.and_then(|der| {
        let c = Certificate::from_der(&der).map_err(|_| PkiError::Malformed)?;
        let ok = c.subject_public_key_info() == &spki
            && c.verify_signed_by(parent.chain[0].subject_public_key_info())
            && c.is_ca()
            && c.subject_name() == &template.subject;
        if ok { Ok(c) } else { Err(PkiError::Malformed) }
    });
    let cert = match checked {
        Ok(c) => c,
        Err(e) => {
            discard_pending(&state, org_id, ca_id, issuance).await;
            return Err(match e {
                PkiError::Refused => {
                    ApiError::unprocessable("the gateway refused to sign this authority")
                }
                e => unavailable(e),
            });
        }
    };
    let a = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                activate(c, ca_id, &cert).await?;
                let facts = AuthorityFacts {
                    org_id,
                    ca_id,
                    parent_id: Some(parent_id),
                    algorithm: alg,
                };
                audit::append(c, org_id, &audit::authority_created(actor, &facts)).await?;
                read_authority(c, ca_id).await
            })
        })
        .await?;
    Ok(created(format!("/v1/pki/authorities/{}", a.id), a))
}

#[allow(clippy::too_many_arguments)]
async fn insert_authority(
    c: &mut PgConnection,
    user: Option<Uuid>,
    org_id: Uuid,
    ca_id: Uuid,
    name: &str,
    parent_id: Option<Uuid>,
    alg: Algorithm,
    key: &clients::NewCaKey,
    cert: Option<&Certificate>,
    chain: &[Vec<u8>],
    constraints: &DnsConstraints,
    path_len: Option<u8>,
    crl_url: Option<&str>,
) -> Result<(), ApiError> {
    let (subject, nb, na) = match cert {
        Some(cert) => {
            let (nb, na) = cert.validity();
            (
                cert.subject(),
                Some(OffsetDateTime::from(nb)),
                Some(OffsetDateTime::from(na)),
            )
        }
        None => (String::new(), None, None),
    };
    let constraints = serde_json::to_string(constraints)
        .map_err(|_| ApiError::new(Kind::Internal, "constraints"))?;
    let n = sql::query(
        "INSERT INTO certificate_authorities (id, org_id, name, parent_id, external, algorithm, status, public_key, \
             wrapped_key, wrap_key_id, certificate, chain, request, subject, not_before, not_after, path_len, \
             name_constraints, crl_url, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $11::bytea IS NULL THEN 'pending' ELSE 'active' END, $7, $8, $9, \
             $11, $12, $13, $14, $15, $16, $17, $18::text::jsonb, $19, $10) \
         ON CONFLICT (org_id, name) DO NOTHING",
    )
    .bind(ca_id)
    .bind(org_id)
    .bind(name)
    .bind(parent_id)
    .bind(key.request.is_some())
    .bind(alg.key())
    .bind(&key.public_key)
    .bind(&key.wrapped_key)
    .bind(&key.wrap_key_id)
    .bind(user)
    .bind(cert.map(|c| c.der().to_vec()))
    .bind(chain)
    .bind(&key.request)
    .bind(subject)
    .bind(nb)
    .bind(na)
    .bind(path_len.map(i32::from))
    .bind(constraints)
    .bind(crl_url)
    .execute(&mut *c)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError::conflict(
            "an authority with that name already exists",
        ));
    }
    Ok(())
}

/// A pending authority takes its certificate and becomes active.
async fn activate(c: &mut PgConnection, ca_id: Uuid, cert: &Certificate) -> Result<(), ApiError> {
    let (nb, na) = cert.validity();
    let n = sql::query(
        "UPDATE certificate_authorities SET certificate = $2, subject = $3, not_before = $4, not_after = $5, \
             status = 'active', updated_at = now() \
         WHERE id = $1 AND status = 'pending'",
    )
    .bind(ca_id)
    .bind(cert.der())
    .bind(cert.subject())
    .bind(OffsetDateTime::from(nb))
    .bind(OffsetDateTime::from(na))
    .execute(&mut *c)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError::conflict(
            "this authority is not waiting for a certificate",
        ));
    }
    Ok(())
}

/// Remove an intermediate whose certificate never came back, so its name is free again.
/// Only this intermediate's own issuance goes: other requests on the parent may be in flight.
async fn discard_pending(state: &AppState, org_id: Uuid, ca_id: Uuid, issuance: Uuid) {
    let done = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                sql::query("DELETE FROM certificate_issuances WHERE id = $1 AND completed_at IS NULL")
                    .bind(issuance)
                    .execute(&mut *c)
                    .await?;
                sql::query("DELETE FROM certificate_authorities WHERE id = $1 AND status = 'pending' AND NOT external")
                    .bind(ca_id)
                    .execute(&mut *c)
                    .await?;
                Ok::<_, ApiError>(())
            })
        })
        .await;
    if done.is_err() {
        tracing::warn!(ca.id = %ca_id, "a pending certificate authority could not be removed");
    }
}

/// Why an intermediate is turned off. It goes on its parent's revocation list with this reason.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub struct DisableQuery {
    /// For an intermediate: `cessation_of_operation` (the default), `key_compromise`, `ca_compromise`,
    /// `superseded`, `affiliation_changed`, `privilege_withdrawn` or `unspecified`. A root takes none: it is on
    /// no list, so take it out of trust stores instead.
    #[serde(default)]
    pub reason: Option<String>,
}

#[utoipa::path(
    post,
    path = "/v1/pki/authorities/{ca_id}/disable",
    operation_id = "disable_certificate_authority",
    tag = "certificates",
    summary = "Turn an authority off: it issues nothing more. An intermediate is also revoked: it goes on its parent's revocation list, signed again at once. Owners and admins.",
    params(("ca_id" = String, Path, description = "Authority id (`ca_...`)"), DisableQuery),
    responses((status = 200, description = "Turned off", body = Authority), WriteErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn disable_authority(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(ca_id_ref): ApiPath<String>,
    query: Result<ApiQuery<DisableQuery>, ApiError>,
) -> Result<Json<Authority>, ApiError> {
    require_manager(&org)?;
    let ca_id = resolve(&state, org, Pid::CertificateAuthority, &ca_id_ref).await?;
    let ApiQuery(query) = query?;
    let reason = match query.reason.as_deref() {
        None => None,
        Some(r) => Some(Reason::from_key(r.trim()).ok_or_else(|| {
            ApiError::validation(
                "`reason` must be unspecified, key_compromise, ca_compromise, affiliation_changed, superseded, \
                 cessation_of_operation or privilege_withdrawn",
            )
        })?),
    };
    let org_id = org.org_id;
    let actor = org.actor();
    let (a, parent) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let current = read_authority(c, ca_id).await?;
                let intermediate = current.kind == "intermediate";
                if reason.is_some() && !intermediate {
                    return Err(ApiError::validation(
                        "a root is on no revocation list, so it takes no `reason`: take it out of trust stores instead",
                    ));
                }
                let revocation = intermediate.then(|| reason.unwrap_or(Reason::CessationOfOperation));
                let row = sql::query(
                    "UPDATE certificate_authorities SET status = 'disabled', updated_at = now(), \
                         revoked_at = CASE WHEN $2::text IS NULL THEN NULL ELSE now() END, revocation_reason = $2 \
                     WHERE id = $1 AND status = 'active' RETURNING parent_id, algorithm",
                )
                .bind(ca_id)
                .bind(revocation.map(Reason::key))
                .fetch_optional(&mut *c)
                .await?;
                let Some(row) = row else {
                    // Already off, or never on: say which.
                    return if current.status == "disabled" {
                        Ok((current, None))
                    } else {
                        Err(ApiError::conflict("this authority is not active"))
                    };
                };
                let parent_id: Option<Uuid> = row.try_get("parent_id")?;
                if let Some(parent) = parent_id {
                    // The parent's next list carries this intermediate, even if it cannot be signed now.
                    sql::query("UPDATE certificate_authorities SET crl_next_update = NULL WHERE id = $1")
                        .bind(parent)
                        .execute(&mut *c)
                        .await?;
                }
                let alg: String = row.try_get("algorithm")?;
                let facts = AuthorityFacts {
                    org_id,
                    ca_id,
                    parent_id,
                    algorithm: Algorithm::from_key(&alg).unwrap_or_default(),
                };
                audit::append(c, org_id, &audit::authority_disabled(actor, &facts, revocation)).await?;
                Ok::<_, ApiError>((read_authority(c, ca_id).await?, parent_id))
            })
        })
        .await?;
    if let Some(parent) = parent
        && let Err(e) = sign_crl(&state, org_id, parent).await
    {
        tracing::warn!(ca.id = %parent, kind = ?e.kind, "the revocation list was not signed again at once");
    }
    Ok(Json(a))
}

fn pem_response(content_type: &'static str, body: String) -> Response {
    let mut r = body.into_response();
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    r
}

#[utoipa::path(
    get,
    path = "/v1/pki/authorities/{ca_id}/chain",
    operation_id = "get_certificate_authority_chain",
    tag = "certificates",
    summary = "The authority's certificate and every one above it up to the root (PEM): what clients trust",
    params(("ca_id" = String, Path, description = "Authority id (`ca_...`)")),
    responses(
        (status = 200, description = "PEM, the authority first and the root last", content_type = "application/pem-certificate-chain", body = String),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn authority_chain(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(ca_id_ref): ApiPath<String>,
) -> Result<Response, ApiError> {
    let ca_id = resolve(&state, org, Pid::CertificateAuthority, &ca_id_ref).await?;
    let s = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { read_signing(c, ca_id, false).await })
        })
        .await?;
    let pem: String = s.chain.iter().map(Certificate::to_pem).collect();
    Ok(pem_response("application/pem-certificate-chain", pem))
}

// ---------------------------------------------------------------------------------------------------------------
// Authorities an outside root certifies: the paid build's routes call these after its plan check.

/// Make an authority an outside root will certify: the core makes its key and signs a certificate request with it.
/// It stays `pending` until [`activate_external`] gives it the certificate the outside root signed.
pub async fn make_external(
    state: &AppState,
    org: OrgBinding,
    name: &str,
    algorithm_key: Option<&str>,
    subject: &NewSubject,
) -> Result<Authority, ApiError> {
    require_manager(&org)?;
    let name = check_name(name)?;
    let alg = algorithm(algorithm_key)?;
    let subject = subject.subject();
    subject.to_name().map_err(invalid)?;
    let keys = ca_keys(state)?;
    let org_id = org.org_id;
    let actor = org.actor();
    let user = org.user;
    let ca_id = Uuid::now_v7();
    let request = ProvisionRequest {
        org_id,
        ca_id,
        algorithm: alg,
        self_sign: None,
        request: Some(RequestSpec {
            subject: subject.clone(),
        }),
    };
    let answer = keys.provision(request.clone()).await.map_err(|e| match e {
        PkiError::Refused => ApiError::validation("the core refused this authority's details"),
        e => unavailable(e),
    })?;
    let key = clients::checked(&request, answer).map_err(unavailable)?;
    let shown = subject
        .to_name()
        .map(|n| ls_pki::name::display(&n))
        .unwrap_or_default();
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                insert_authority(
                    c,
                    user,
                    org_id,
                    ca_id,
                    &name,
                    None,
                    alg,
                    &key,
                    None,
                    &[],
                    &DnsConstraints::default(),
                    None,
                    None,
                )
                .await?;
                sql::query("UPDATE certificate_authorities SET subject = $2 WHERE id = $1")
                    .bind(ca_id)
                    .bind(shown)
                    .execute(&mut *c)
                    .await?;
                let facts = AuthorityFacts {
                    org_id,
                    ca_id,
                    parent_id: None,
                    algorithm: alg,
                };
                audit::append(c, org_id, &audit::authority_created(actor, &facts)).await?;
                read_authority(c, ca_id).await
            })
        })
        .await
}

/// Give a pending external authority the certificate its outside root signed, and the chain above it (PEM, the
/// issuer first). The certificate must be for this authority's key, be an authority's, and verify up the chain.
pub async fn activate_external(
    state: &AppState,
    org: OrgBinding,
    ca_ref: &str,
    certificate_pem: &str,
    chain_pem: &str,
) -> Result<Authority, ApiError> {
    require_manager(&org)?;
    let ca_id = resolve(state, org, Pid::CertificateAuthority, ca_ref).await?;
    let cert = Certificate::from_pem(certificate_pem)
        .map_err(|_| ApiError::validation("`certificate` is not a PEM certificate"))?;
    let above = ls_pki::pem::split_blocks(chain_pem)
        .iter()
        .map(|p| Certificate::from_pem(p))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| {
            ApiError::validation("`chain` holds something that is not a PEM certificate")
        })?;
    if above.is_empty() || above.len() > 8 {
        return Err(ApiError::validation(
            "`chain` must hold the outside root and any authorities between (1 to 8)",
        ));
    }
    if !cert.is_ca() {
        return Err(ApiError::validation(
            "the certificate is not an authority's (basic constraints CA:TRUE)",
        ));
    }
    let mut full = vec![cert.clone()];
    full.extend(above.iter().cloned());
    ls_pki::cert::verify_chain(&full, SystemTime::now())
        .map_err(|e| ApiError::validation(format!("the chain does not verify: {e}")))?;
    let org_id = org.org_id;
    let actor = org.actor();
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "SELECT public_key, algorithm, external, status FROM certificate_authorities WHERE id = $1 FOR UPDATE",
                )
                .bind(ca_id)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let external: bool = row.try_get("external")?;
                let status: String = row.try_get("status")?;
                if !external || status != "pending" {
                    return Err(ApiError::conflict("this authority is not waiting for a certificate"));
                }
                let public: Vec<u8> = row.try_get("public_key")?;
                use der::Encode as _;
                let theirs = cert.subject_public_key_info().to_der().map_err(|_| ApiError::validation("bad key"))?;
                if public != theirs {
                    return Err(ApiError::validation("the certificate is not for this authority's key"));
                }
                let chain: Vec<Vec<u8>> = above.iter().map(|c| c.der().to_vec()).collect();
                let constraints = cert
                    .name_constraints()
                    .ok()
                    .flatten()
                    .and_then(|nc| DnsConstraints::from_extension(&nc).ok())
                    .unwrap_or_default();
                let path_len = cert.basic_constraints().ok().flatten().and_then(|b| b.path_len_constraint).map(i32::from);
                if path_len.is_some_and(|n| n > i32::from(MAX_PATH_LEN)) {
                    return Err(ApiError::validation(
                        "the certificate allows more than 10 intermediates below it; Locksmith keeps to 10",
                    ));
                }
                sql::query(
                    "UPDATE certificate_authorities SET chain = $2, path_len = $3, name_constraints = $4::text::jsonb \
                     WHERE id = $1",
                )
                .bind(ca_id)
                .bind(&chain)
                .bind(path_len)
                .bind(serde_json::to_string(&constraints).unwrap_or_else(|_| "{}".into()))
                .execute(&mut *c)
                .await?;
                activate(c, ca_id, &cert).await?;
                let alg: String = row.try_get("algorithm")?;
                let facts = AuthorityFacts {
                    org_id,
                    ca_id,
                    parent_id: None,
                    algorithm: Algorithm::from_key(&alg).unwrap_or_default(),
                };
                audit::append(c, org_id, &audit::authority_activated(actor, &facts)).await?;
                read_authority(c, ca_id).await
            })
        })
        .await
}

// ---------------------------------------------------------------------------------------------------------------
// Certificates.

macro_rules! cert_cols {
    () => {
        "cert.id, cert.public_id, ca.public_id AS ca_public_id, cert.ca_id, cert.serial, cert.profile, cert.subject, cert.common_name, cert.alt_names::text AS alt_names, \
         cert.key_type, cert.not_before, cert.not_after, cert.der, cert.fingerprint, cert.revoked_at, \
         cert.revocation_reason, cert.created_at, ca.certificate AS ca_certificate, ca.chain AS ca_chain \
         FROM certificates cert JOIN certificate_authorities ca ON ca.org_id = cert.org_id AND ca.id = cert.ca_id"
    };
}

fn certificate_of(r: &PgRow, now: OffsetDateTime) -> Result<IssuedCertificate, ApiError> {
    let der: Vec<u8> = r.try_get("der")?;
    let ca: Option<Vec<u8>> = r.try_get("ca_certificate")?;
    let above: Vec<Vec<u8>> = r.try_get("ca_chain")?;
    let pem = ls_pki::pem::encode("CERTIFICATE", &der);
    let chain_pem: String = std::iter::once(der.as_slice())
        .chain(ca.as_deref())
        .chain(above.iter().map(Vec::as_slice))
        .map(|d| ls_pki::pem::encode("CERTIFICATE", d))
        .collect();
    let alt: AltNames =
        serde_json::from_str(&r.try_get::<String, _>("alt_names")?).unwrap_or_default();
    let revoked_at = r
        .try_get::<Option<OffsetDateTime>, _>("revoked_at")?
        .map(|t| t.to_offset(time::UtcOffset::UTC));
    let not_after = utc(r, "not_after")?;
    let key_type: String = r.try_get("key_type")?;
    Ok(IssuedCertificate {
        id: r.try_get("public_id")?,
        ca_id: r.try_get("ca_public_id")?,
        serial: r.try_get("serial")?,
        profile: r.try_get("profile")?,
        subject: r.try_get("subject")?,
        common_name: r.try_get("common_name")?,
        names: CertificateNames::from_alt(&alt),
        post_quantum: Algorithm::from_key(&key_type).is_some_and(Algorithm::is_post_quantum),
        key_type,
        not_before: utc(r, "not_before")?,
        not_after,
        fingerprint: r.try_get("fingerprint")?,
        state: if revoked_at.is_some() {
            "revoked"
        } else if not_after <= now {
            "expired"
        } else {
            "active"
        }
        .to_owned(),
        revoked_at,
        revocation_reason: r.try_get("revocation_reason")?,
        certificate_pem: pem,
        chain_pem,
        created_at: utc(r, "created_at")?,
    })
}

async fn read_certificate(c: &mut PgConnection, id: Uuid) -> Result<IssuedCertificate, ApiError> {
    let row = sql::query(concat!("SELECT ", cert_cols!(), " WHERE cert.id = $1"))
        .bind(id)
        .fetch_optional(&mut *c)
        .await?
        .ok_or_else(ApiError::not_found)?;
    certificate_of(&row, OffsetDateTime::now_utc())
}

#[utoipa::path(
    get,
    path = "/v1/pki/certificates",
    operation_id = "list_certificates",
    tag = "certificates",
    summary = "Certificates the workspace's authorities issued",
    params(CertificateFilter),
    responses((status = 200, description = "Newest first (soonest to expire first with `expires_within_days`)", body = CertificateList), ListErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_certificates(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(filter): ApiQuery<CertificateFilter>,
) -> Result<Json<CertificateList>, ApiError> {
    if filter.expires_within_days.is_some_and(|d| d > 3650) {
        return Err(ApiError::validation(
            "`expires_within_days` must be at most 3650",
        ));
    }
    let (items, truncated) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let ca_id = match filter.ca_id.as_deref() {
                    Some(p) => Some(Pid::CertificateAuthority.resolve(c, p).await?),
                    None => None,
                };
                let rows = sql::query(concat!(
                    "SELECT ",
                    cert_cols!(),
                    " WHERE ($1::uuid IS NULL OR cert.ca_id = $1) \
                       AND ($2::int IS NULL OR (cert.revoked_at IS NULL AND cert.not_after <= now() + make_interval(days => $2))) \
                     ORDER BY CASE WHEN $2::int IS NULL THEN NULL ELSE cert.not_after END ASC, cert.created_at DESC \
                     LIMIT $3"
                ))
                .bind(ca_id)
                .bind(filter.expires_within_days.map(|d| d as i32))
                .bind(MAX_LIST + 1)
                .fetch_all(&mut *c)
                .await?;
                let mut rows = rows;
                let truncated = super::cap(&mut rows, MAX_LIST);
                let now = OffsetDateTime::now_utc();
                let items = rows
                    .iter()
                    .map(|r| certificate_of(r, now))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok::<_, ApiError>((items, truncated))
            })
        })
        .await?;
    Ok(Json(CertificateList { items, truncated }))
}

#[utoipa::path(
    get,
    path = "/v1/pki/certificates/{certificate_id}",
    operation_id = "get_certificate",
    tag = "certificates",
    summary = "One issued certificate, with its chain",
    params(("certificate_id" = String, Path, description = "Certificate id (`crt_...`)")),
    responses((status = 200, description = "The certificate", body = IssuedCertificate), ReadErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_certificate(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(id_ref): ApiPath<String>,
) -> Result<Json<IssuedCertificate>, ApiError> {
    let id = resolve(&state, org, Pid::Certificate, &id_ref).await?;
    let cert = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { read_certificate(c, id).await })
        })
        .await?;
    Ok(Json(cert))
}

fn profile(p: Option<&str>) -> Result<Profile, ApiError> {
    match p.map(str::trim) {
        None | Some("server") => Ok(Profile::Server),
        Some("client") => Ok(Profile::Client),
        Some("server_client") => Ok(Profile::ServerClient),
        Some(_) => Err(ApiError::validation(
            "`profile` must be server, client or server_client",
        )),
    }
}

fn profile_key(p: Profile) -> &'static str {
    match p {
        Profile::Client => "client",
        Profile::ServerClient => "server_client",
        _ => "server",
    }
}

#[utoipa::path(
    post,
    path = "/v1/pki/authorities/{ca_id}/certificates",
    operation_id = "issue_certificate",
    tag = "certificates",
    summary = "Issue a certificate from a certificate request. Workspace owners and admins.",
    params(("ca_id" = String, Path, description = "The issuing authority (`ca_...`)")),
    request_body = NewCertificate,
    responses(
        (status = 201, description = "Issued", body = IssuedCertificate),
        (status = 503, description = "The gateway is not reachable; nothing was issued"),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn issue(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(ca_id_ref): ApiPath<String>,
    input: Result<ApiJson<NewCertificate>, ApiError>,
) -> Result<Response, ApiError> {
    require_manager(&org)?;
    let ca_id = resolve(&state, org, Pid::CertificateAuthority, &ca_id_ref).await?;
    let ApiJson(input) = input?;
    let profile = profile(input.profile.as_deref())?;
    let lifetime = input.validity_days.unwrap_or(DEFAULT_LEAF_DAYS);
    if lifetime == 0 {
        return Err(ApiError::validation("`validity_days` must be at least 1"));
    }
    let csr = Csr::parse(input.csr.trim().as_bytes()).map_err(|e| {
        ApiError::validation(format!(
            "`csr` is not a valid, signed certificate request: {e}"
        ))
    })?;
    let names = match &input.names {
        Some(n) if !n.is_empty() => n.to_alt()?,
        _ => csr.alt_names.clone(),
    };
    let names = names.normalized().map_err(invalid)?;
    if names.is_empty() {
        return Err(ApiError::validation(
            "a certificate needs at least one name (`names`, or in the request)",
        ));
    }
    let signer = ca_signer(&state)?;
    let org_id = org.org_id;
    let actor = org.actor();
    let user = org.user;
    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .unwrap_or_else(|_| OffsetDateTime::now_utc());
    let not_before = now - Duration::seconds(BACKDATE_SECS);
    let issuer = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { read_signing(c, ca_id, false).await })
        })
        .await?;
    if issuer.status != "active" {
        return Err(ApiError::conflict("this authority is not active"));
    }
    // Never before the authority's own start (an outside root may have certified it a moment ago).
    let not_before = not_before.max(OffsetDateTime::from(issuer.chain[0].validity().0));
    let mut not_after = not_before + days(lifetime);
    if let Some(end) = issuer.not_after {
        if end <= now {
            return Err(ApiError::conflict("this authority has expired"));
        }
        not_after = not_after.min(end);
    }
    let template = Template {
        profile,
        subject: csr.subject.clone(),
        public_key: csr.public_key.clone(),
        alt_names: names.clone(),
        not_before: system(not_before),
        not_after: system(not_after),
        path_len: None,
        name_constraints: DnsConstraints::default(),
        crl_url: issuer.crl_url.clone(),
    };
    // The same checks the gateway makes before it signs, so a refusal says why.
    cert::check(&template, &issuer.chain).map_err(invalid)?;
    let spec = CertificateSpec::from_template(&template).map_err(invalid)?;
    let issuance = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { insert_issuance(c, org_id, ca_id, "certificate", &spec).await })
        })
        .await?;
    let der = signer.sign(org_id, issuance).await.map_err(|e| match e {
        PkiError::Refused => {
            ApiError::unprocessable("the gateway refused to sign this certificate")
        }
        e => unavailable(e),
    })?;
    let cert = Certificate::from_der(&der).map_err(|_| unavailable(PkiError::Malformed))?;
    let issuer_key = issuer.chain[0].subject_public_key_info();
    if cert.subject_public_key_info() != &csr.public_key
        || !cert.verify_signed_by(issuer_key)
        || cert.is_ca()
        || cert.subject_name() != &csr.subject
    {
        return Err(unavailable(PkiError::Malformed));
    }
    let (nb, na) = cert.validity();
    let serial = cert.serial_hex();
    let key_type = csr.key_type.name();
    let alt_json =
        serde_json::to_string(&names).map_err(|_| ApiError::new(Kind::Internal, "names"))?;
    let common_name = ls_pki::name::common_name(&csr.subject);
    let row = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let id: Uuid = sql::query_scalar(
                    "INSERT INTO certificates (org_id, ca_id, serial, profile, subject, common_name, alt_names, key_type, \
                         not_before, not_after, der, fingerprint, created_by) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7::text::jsonb, $8, $9, $10, $11, $12, $13) RETURNING id",
                )
                .bind(org_id)
                .bind(ca_id)
                .bind(&serial)
                .bind(profile_key(profile))
                .bind(cert.subject())
                .bind(common_name)
                .bind(alt_json)
                .bind(&key_type)
                .bind(OffsetDateTime::from(nb))
                .bind(OffsetDateTime::from(na))
                .bind(cert.der())
                .bind(cert.fingerprint_sha256())
                .bind(user)
                .fetch_one(&mut *c)
                .await?;
                audit::append(c, org_id, &audit::certificate_issued(actor, org_id, ca_id, id, &serial, &key_type)).await?;
                read_certificate(c, id).await
            })
        })
        .await?;
    Ok(created(format!("/v1/pki/certificates/{}", row.id), row))
}

#[utoipa::path(
    post,
    path = "/v1/pki/certificates/{certificate_id}/revoke",
    operation_id = "revoke_certificate",
    tag = "certificates",
    summary = "Revoke a certificate: it goes on its authority's revocation list, signed again at once. Owners and admins.",
    params(("certificate_id" = String, Path, description = "Certificate id (`crt_...`)")),
    request_body = Revocation,
    responses((status = 200, description = "Revoked", body = IssuedCertificate), WriteErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn revoke(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(id_ref): ApiPath<String>,
    input: Result<ApiJson<Revocation>, ApiError>,
) -> Result<Json<IssuedCertificate>, ApiError> {
    require_manager(&org)?;
    let id = resolve(&state, org, Pid::Certificate, &id_ref).await?;
    let ApiJson(input) = input?;
    let reason = match input.reason.as_deref() {
        None => Reason::Unspecified,
        Some(r) => Reason::from_key(r.trim()).ok_or_else(|| {
            ApiError::validation(
                "`reason` must be unspecified, key_compromise, ca_compromise, affiliation_changed, superseded, \
                 cessation_of_operation or privilege_withdrawn",
            )
        })?,
    };
    let org_id = org.org_id;
    let actor = org.actor();
    let (cert, ca_id) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "UPDATE certificates SET revoked_at = now(), revocation_reason = $2 \
                     WHERE id = $1 AND revoked_at IS NULL RETURNING ca_id, serial",
                )
                .bind(id)
                .bind(reason.key())
                .fetch_optional(&mut *c)
                .await?;
                let Some(row) = row else {
                    let cert = read_certificate(c, id).await?;
                    return Err(if cert.revoked_at.is_some() {
                        ApiError::conflict("this certificate is already revoked")
                    } else {
                        ApiError::not_found()
                    });
                };
                let ca_id: Uuid = row.try_get("ca_id")?;
                let serial: String = row.try_get("serial")?;
                // The next fetch of the list signs a new one even if this one cannot be signed now.
                sql::query(
                    "UPDATE certificate_authorities SET crl_next_update = NULL WHERE id = $1",
                )
                .bind(ca_id)
                .execute(&mut *c)
                .await?;
                audit::append(
                    c,
                    org_id,
                    &audit::certificate_revoked(actor, org_id, ca_id, id, &serial, reason),
                )
                .await?;
                Ok::<_, ApiError>((read_certificate(c, id).await?, ca_id))
            })
        })
        .await?;
    if let Err(e) = sign_crl(&state, org_id, ca_id).await {
        tracing::warn!(ca.id = %ca_id, kind = ?e.kind, "the revocation list was not signed again at once");
    }
    Ok(Json(cert))
}

// ---------------------------------------------------------------------------------------------------------------
// Revocation lists.

/// Sign a new revocation list for an authority and store it. Answers its DER.
pub async fn sign_crl(state: &AppState, org_id: Uuid, ca_id: Uuid) -> Result<Vec<u8>, ApiError> {
    let signer = ca_signer(state)?;
    let now = OffsetDateTime::now_utc();
    let (issuance, number, issuer_key) = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let s = read_signing(c, ca_id, true).await?;
                let number: i64 = sql::query_scalar(
                    "UPDATE certificate_authorities SET crl_number = crl_number + 1 WHERE id = $1 RETURNING crl_number",
                )
                .bind(ca_id)
                .fetch_one(&mut *c)
                .await?;
                let rows = sql::query(
                    "SELECT serial, revoked_at, revocation_reason FROM certificates \
                     WHERE ca_id = $1 AND revoked_at IS NOT NULL AND not_after > now() ORDER BY revoked_at",
                )
                .bind(ca_id)
                .fetch_all(&mut *c)
                .await?;
                let revoked = rows
                    .iter()
                    .map(|r| {
                        let at: OffsetDateTime = r.try_get("revoked_at")?;
                        let reason: String = r.try_get("revocation_reason")?;
                        Ok(RevokedSpec {
                            serial: r.try_get("serial")?,
                            revoked_at: at.unix_timestamp(),
                            reason: Reason::from_key(&reason).unwrap_or(Reason::Unspecified),
                        })
                    })
                    .collect::<Result<Vec<_>, ApiError>>()?;
                // Intermediates it certified that were turned off.
                let below = sql::query(
                    "SELECT certificate, revoked_at, revocation_reason FROM certificate_authorities \
                     WHERE parent_id = $1 AND revoked_at IS NOT NULL AND not_after > now() ORDER BY revoked_at",
                )
                .bind(ca_id)
                .fetch_all(&mut *c)
                .await?;
                let mut revoked = revoked;
                for r in &below {
                    let der: Vec<u8> = r.try_get("certificate")?;
                    let cert = Certificate::from_der(&der)
                        .map_err(|_| ApiError::new(Kind::Internal, "a stored certificate does not parse"))?;
                    let at: OffsetDateTime = r.try_get("revoked_at")?;
                    let reason: String = r.try_get("revocation_reason")?;
                    revoked.push(RevokedSpec {
                        serial: cert.serial_hex(),
                        revoked_at: at.unix_timestamp(),
                        reason: Reason::from_key(&reason).unwrap_or(Reason::Unspecified),
                    });
                }
                let spec = CrlSpec {
                    number: u64::try_from(number).unwrap_or_default(),
                    this_update: now.unix_timestamp() - BACKDATE_SECS,
                    next_update: (now + Duration::days(CRL_DAYS)).unix_timestamp(),
                    revoked,
                };
                let issuance = insert_issuance(c, org_id, ca_id, "crl", &spec).await?;
                Ok::<_, ApiError>((issuance, number, s.chain[0].clone()))
            })
        })
        .await?;
    let der = signer.sign(org_id, issuance).await.map_err(|e| match e {
        PkiError::Refused => {
            ApiError::unprocessable("the gateway refused to sign this revocation list")
        }
        e => unavailable(e),
    })?;
    let crl = ls_pki::crl::Crl::from_der(&der).map_err(|_| unavailable(PkiError::Malformed))?;
    if !crl.verify_signed_by(&issuer_key) {
        return Err(unavailable(PkiError::Malformed));
    }
    let next = now + Duration::days(CRL_DAYS);
    let stored = der.clone();
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                // A newer list signed meanwhile wins.
                sql::query(
                    "UPDATE certificate_authorities SET crl = $2, crl_next_update = $3 WHERE id = $1 AND crl_number = $4",
                )
                .bind(ca_id)
                .bind(stored)
                .bind(next)
                .bind(number)
                .execute(&mut *c)
                .await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(der)
}

#[utoipa::path(
    get,
    path = "/v1/pki/authorities/{ca_id}/crl",
    operation_id = "get_certificate_revocation_list",
    tag = "certificates",
    summary = "The authority's current revocation list (DER), signed again when it has less than a day left",
    params(("ca_id" = String, Path, description = "Authority id (`ca_...`)")),
    responses(
        (status = 200, description = "DER", content_type = "application/pkix-crl", body = Vec<u8>),
        (status = 503, description = "No list is stored and the gateway is not reachable"),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn crl(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(ca_id_ref): ApiPath<String>,
) -> Result<Response, ApiError> {
    let ca_id = resolve(&state, org, Pid::CertificateAuthority, &ca_id_ref).await?;
    let org_id = org.org_id;
    let stored: Option<Vec<u8>> = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "SELECT status, crl, crl_next_update > now() + make_interval(secs => $2) AS fresh \
                     FROM certificate_authorities WHERE id = $1",
                )
                .bind(ca_id)
                .bind(CRL_REFRESH_SECS as f64)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let status: String = row.try_get("status")?;
                if status == "pending" {
                    return Err(ApiError::conflict("this authority has no certificate yet"));
                }
                let fresh: Option<bool> = row.try_get("fresh")?;
                Ok::<_, ApiError>(if fresh == Some(true) { row.try_get("crl")? } else { None })
            })
        })
        .await?;
    let der = match stored {
        Some(der) => der,
        None => sign_crl(&state, org_id, ca_id).await?,
    };
    let mut r = der.into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/pkix-crl"),
    );
    Ok(r)
}

// ---------------------------------------------------------------------------------------------------------------
// What the gateway reads back.

#[utoipa::path(
    get,
    path = "/internal/v1/pki/issuances/{issuance_id}",
    operation_id = "read_certificate_issuance",
    tag = "internal",
    summary = "Gateway: what to sign for an issuance, once and within a minute of it being written",
    params(("issuance_id" = Uuid, Path, description = "Issuance id")),
    responses(
        (status = 200, description = "The issuance: the authority's wrapped key and chain, and the certificate or list to sign", content_type = "application/json"),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn issuance(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(issuance_id): ApiPath<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let org_id = org.org_id;
    let body = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                // Read once: a second read of the same issuance answers 404.
                let row = sql::query(
                    "UPDATE certificate_issuances i SET completed_at = now() \
                     FROM certificate_authorities ca \
                     WHERE i.id = $1 AND i.org_id = $2 AND ca.org_id = i.org_id AND ca.id = i.ca_id \
                       AND i.completed_at IS NULL AND i.created_at > now() - make_interval(secs => $3) \
                       AND ca.certificate IS NOT NULL \
                       AND (ca.status = 'active' OR (ca.status = 'disabled' AND i.kind = 'crl')) \
                     RETURNING i.kind, i.spec::text AS spec, ca.id AS ca_id, ca.algorithm, ca.wrapped_key, \
                               ca.certificate, ca.chain",
                )
                .bind(issuance_id)
                .bind(org_id)
                .bind(ISSUANCE_WINDOW_SECS)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let kind: String = row.try_get("kind")?;
                let spec: String = row.try_get("spec")?;
                let alg: String = row.try_get("algorithm")?;
                let own: Vec<u8> = row.try_get("certificate")?;
                let above: Vec<Vec<u8>> = row.try_get("chain")?;
                let internal = |_| ApiError::new(Kind::Internal, "a stored issuance does not parse");
                let issuance = Issuance {
                    issuance_id,
                    ca: IssuingCa {
                        ca_id: row.try_get("ca_id")?,
                        algorithm: Algorithm::from_key(&alg).ok_or_else(|| ApiError::new(Kind::Internal, "algorithm"))?,
                        wrapped_key: wire::b64(&row.try_get::<Vec<u8>, _>("wrapped_key")?),
                        chain: std::iter::once(own).chain(above).map(|d| wire::b64(&d)).collect(),
                    },
                    certificate: if kind == "certificate" { Some(serde_json::from_str(&spec).map_err(internal)?) } else { None },
                    crl: if kind == "crl" { Some(serde_json::from_str(&spec).map_err(internal)?) } else { None },
                };
                serde_json::to_value(issuance).map_err(|_| ApiError::new(Kind::Internal, "issuance"))
            })
        })
        .await?;
    tracing::info!(issuance.id = %issuance_id, "certificate issuance served");
    Ok(Json(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_profiles_and_algorithms_are_checked() {
        assert!(check_name("  ").is_err());
        assert!(check_name(&"x".repeat(101)).is_err());
        assert_eq!(check_name(" Acme Root ").unwrap(), "Acme Root");
        assert_eq!(algorithm(None).unwrap(), Algorithm::MlDsa65);
        assert_eq!(
            algorithm(Some("ml-dsa-65+ecdsa-p256")).unwrap(),
            Algorithm::MlDsa65EcdsaP256
        );
        assert!(algorithm(Some("rsa-2048")).is_err());
        assert_eq!(profile(None).unwrap(), Profile::Server);
        assert_eq!(
            profile(Some("server_client")).unwrap(),
            Profile::ServerClient
        );
        assert!(profile(Some("root")).is_err());
        assert!(profile(Some("intermediate")).is_err());
    }

    #[test]
    fn names_round_trip_and_bad_ips_are_refused() {
        let n = CertificateNames {
            dns: vec!["api.example.com".into()],
            ip: vec!["10.0.0.1".into(), "::1".into()],
            email: vec![],
            uri: vec![],
        };
        let alt = n.to_alt().unwrap();
        let back = CertificateNames::from_alt(&alt);
        assert_eq!(back.ip, ["10.0.0.1", "::1"]);
        let bad = CertificateNames {
            ip: vec!["10.0.0".into()],
            ..Default::default()
        };
        assert!(bad.to_alt().is_err());
    }
}
