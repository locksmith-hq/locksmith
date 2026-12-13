//! `GET /v1/install/update`: whether a newer Locksmith release is out, for the owners and admins of a self-hosted
//! install ([`crate::update_check`], decision SH-8). Members get `403`. The server reads the release list itself, once
//! a day; this route only answers what it last read, so opening the console never reaches the internet.

use axum::Json;
use axum::extract::State;
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::ToSchema;

use super::responses::ReadErrors;
use crate::app::AppState;
use crate::auth::{HumanSession, OrgBinding, OrgRole};
use crate::problem::ApiError;

/// The running version and the newest release after it.
#[derive(Debug, Serialize, ToSchema)]
pub struct InstallUpdate {
    /// The version this server runs.
    pub current: String,
    /// `false` when this install does not check: the hosted service, or `LOCKSMITH_UPDATE_CHECK=0`.
    pub checking: bool,
    /// The newest release newer than `current`, without the leading `v`; null when there is none or nothing was
    /// read yet.
    #[schema(required = true)]
    pub latest: Option<String>,
    /// That release's page, with its notes; null with `latest`.
    #[schema(required = true)]
    pub url: Option<String>,
    /// When the release list was last read; null before the first read (a few minutes after start).
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub checked_at: Option<OffsetDateTime>,
    /// When the last read of the release list failed (no way out to the internet, an error from GitHub); null when
    /// the last read worked or none was tried yet. `latest` and `checked_at` still say what the last good read found.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub failed_at: Option<OffsetDateTime>,
}

#[utoipa::path(
    get,
    path = "/v1/install/update",
    operation_id = "get_install_update",
    tag = "orgs",
    summary = "Whether a newer release is out (owners and admins)",
    description = "On a self-hosted install the server reads the public list of Locksmith releases once a day and sends nothing about the install. This answers what it last read. Owners and admins only.",
    responses((status = 200, description = "OK", body = InstallUpdate), ReadErrors),
    security(("bearer" = [])),
)]
pub async fn get(
    State(state): State<AppState>,
    org: OrgBinding,
    _s: HumanSession,
) -> Result<Json<InstallUpdate>, ApiError> {
    if !matches!(org.role, Some(OrgRole::Owner | OrgRole::Admin)) {
        return Err(ApiError::forbidden());
    }
    Ok(Json(match state.update_check() {
        Some(check) => {
            let (newer, checked_at) = check.latest();
            InstallUpdate {
                current: check.current(),
                checking: true,
                latest: newer.as_ref().map(|n| n.version.clone()),
                url: newer.map(|n| n.url),
                checked_at,
                failed_at: check.failed_at(),
            }
        }
        None => InstallUpdate {
            current: env!("CARGO_PKG_VERSION").to_owned(),
            checking: false,
            latest: None,
            url: None,
            checked_at: None,
            failed_at: None,
        },
    }))
}
