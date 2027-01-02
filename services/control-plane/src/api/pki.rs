//! Certificates: a workspace's own certificate authorities, post-quantum by default.
//!
//! - An authority is a root (it signs itself), an intermediate (a root or another intermediate of the workspace
//!   signs it) or, on a paid plan, an authority an outside root certifies. That one is not in this build: the paid
//!   build makes it from the building blocks below ([`provision_key`], [`insert_authority`], [`activate`],
//!   [`read_authority`]), which roots and intermediates use too. Every key is ML-DSA-65 unless asked otherwise:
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
    self, CertificateSpec, CrlSpec, Issuance, IssuingCa, ProvisionRequest, RevokedSpec, RootSpec,
};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{CreateErrors, InternalReadErrors, ListErrors, ReadErrors, WriteErrors};
pub use super::visible_name as check_name;
use super::{created, utc};
use crate::app::AppState;
use crate::audit::{self, AuthorityFacts};
use crate::auth::{OrgBinding, ServiceOrgBinding};
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, PgRow, Row};
use crate::pki::{self as clients, PkiError};
use crate::plans::{self, Counted};
use crate::problem::{ApiError, Kind};
use crate::public_id::Kind as Pid;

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

mod authorities;
mod certificates;
mod revocation_list;
mod shapes;

pub use authorities::*;
pub use certificates::*;
pub use revocation_list::*;
pub use shapes::*;

/// The uuid of the row a public id names, in the caller's workspace (`404` otherwise).
/// An authority's or certificate's public id, as this workspace's internal id.
pub async fn resolve(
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
/// The most intermediates an authority may allow below it (the table's own limit).
pub const MAX_PATH_LEN: u8 = 10;
const MAX_LIST: i64 = 500;

/// Refuses a caller without [`Permission::CertificatesManage`], with this API's own message.
fn require_manager(org: &OrgBinding) -> Result<(), ApiError> {
    if org.has(Permission::CertificatesManage) {
        Ok(())
    } else {
        Err(ApiError::new(
            Kind::PolicyDenied,
            "Only workspace owners and admins manage certificate authorities and issue certificates.",
        ))
    }
}

/// A certificate library refusal, as a validation error.
pub fn invalid(e: ls_pki::Error) -> ApiError {
    match e {
        ls_pki::Error::Invalid(why) => ApiError::validation(why),
        ls_pki::Error::NotPermitted(why) => ApiError::validation(format!("not permitted: {why}")),
        other => ApiError::validation(other.to_string()),
    }
}

/// The core or the gateway failed: logged, and answered as unavailable.
pub fn unavailable(e: PkiError) -> ApiError {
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

/// Ask the core for an authority's key (and its self-signed certificate or certificate request, as `request` says),
/// and check its answer.
pub async fn provision_key(
    state: &AppState,
    request: &ProvisionRequest,
) -> Result<clients::NewCaKey, ApiError> {
    let answer = ca_keys(state)?
        .provision(request.clone())
        .await
        .map_err(|e| match e {
            PkiError::Refused => ApiError::validation("the core refused this authority's details"),
            e => unavailable(e),
        })?;
    clients::checked(request, answer).map_err(unavailable)
}

/// The algorithm asked for, ML-DSA-65 when none is.
pub fn algorithm(input: Option<&str>) -> Result<Algorithm, ApiError> {
    match input {
        None => Ok(Algorithm::default()),
        Some(a) => Algorithm::from_key(a.trim()).ok_or_else(|| {
            ApiError::validation(
                "`algorithm` must be ml-dsa-44, ml-dsa-65, ml-dsa-87, ml-dsa-65+ecdsa-p256 or ecdsa-p256",
            )
        }),
    }
}

fn days(n: u32) -> Duration {
    Duration::days(i64::from(n))
}

fn system(t: OffsetDateTime) -> SystemTime {
    SystemTime::from(t)
}

#[cfg(test)]
mod tests;
