//! Service-to-service routes under `/internal/v1` (S3 design decision 2; S4 decision 4).
//!
//! The gateway fetches the stored envelope of one secret version here: the A0-7 ciphertext, the
//! KMS-wrapped DEK and the key id. None of it is plaintext, and the control plane cannot unwrap
//! the DEK (its KMS token may only encrypt, S2 decision 4), so this route returns no secret
//! value. It is reachable only with the gateway service token ([`ServiceOrgBinding`]), and the
//! read runs in a tenant transaction for the org the gateway names, so another org's secret is a
//! `404`, the same as one that does not exist.
//!
//! `GET /internal/v1/agents/{agent_id}/grants` gives the gateway an agent's unexpired grants
//! (ids, secret names and modes; never a value), so it can enforce them before any unwrap. The
//! same service token and org scoping apply. The gateway names the secrets a call uses (`secrets`), so an answer stays
//! small however many the agent may use; to show an agent its keys it reads pages (`limit`).
//!
//! `POST /internal/v1/audit/events` appends a relay event (`relay.attempt`, `relay.outcome`,
//! `relay.denied`, for Git `git.fetch`, `git.push`, `git.denied`, `credential.issued` for a
//! short-lived credential the agent MCP issued, and for AWS credential vending
//! `aws.credentials.issued`, `aws.credentials.denied`) to the org's audit ledger (S5 design decision 5). The body is typed end to
//! end: kinds, outcomes and methods are closed enums mapped to static codes, ids are UUIDs, the
//! host is validated as a bare host name or IP, and unknown fields are refused. There is no field
//! for a URL, path, query, header or body, so none of them can reach the ledger.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ls_audit::{Actor, Attrs, Code, Event, Host, Target, Text, attr, kind, outcome};
use serde::{Deserialize, Serialize};
use sqlx_core::sql_str::AssertSqlSafe;
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::agent_reach::{Reached, reached, reached_among};
use super::agent_sessions::{Said, SessionUse, tag_event};
use super::agents::{GrantMode, GrantScope};
use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{InternalReadErrors, InternalWriteErrors};
use super::{exists_or_404, one};
use crate::agent_profile;
use crate::app::AppState;
use crate::auth::ServiceOrgBinding;
use crate::db::sql::{self, Row};
use crate::mcp_store;
use crate::problem::{ApiError, Kind, Problem};
use crate::public_id;

mod agent_calls;
mod grants;
mod mcp_upstream;
mod relay_event;

pub use agent_calls::*;
pub use grants::*;
pub use mcp_upstream::*;
pub use relay_event::*;

/// The stored envelope of one secret version. Ciphertext and a wrapped data key only: never the
/// value, and never an unwrapped key.
#[derive(Debug, Serialize, ToSchema)]
pub struct SecretVersionMaterial {
    pub secret_id: Uuid,
    pub version: u32,
    /// The KMS key the data key is wrapped under, e.g. `gateway:v1`.
    pub key_id: String,
    /// A0-7 ciphertext blob (header, nonce, ciphertext, tag), standard base64 with padding.
    #[schema(content_encoding = "base64")]
    pub ciphertext: String,
    /// A0-7 `dek-wrap` blob (the KMS-wrapped data key), standard base64 with padding.
    #[schema(content_encoding = "base64")]
    pub wrapped_dek: String,
    /// Only for a version sealed in the browser (t7, `wrapped_dek` alg_id 3): the environment seal key the data key
    /// was sealed to, with its private half still KMS-wrapped. The gateway unwraps that, then opens the data key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seal_key: Option<SealKeyMaterial>,
}

/// The KMS-wrapped private half of an environment seal key (t7). Never the key itself.
#[derive(Debug, Serialize, ToSchema)]
pub struct SealKeyMaterial {
    /// The environment the key belongs to (the KMS binding's `secret_id`, at version 0).
    pub environment_id: Uuid,
    /// The KMS key the private half is wrapped under, e.g. `gateway:v1`.
    pub wrap_key_id: String,
    /// A0-7 `dek-wrap` blob of the private half (KMS-wrapped), standard base64 with padding.
    #[schema(content_encoding = "base64")]
    pub wrapped_key: String,
}

#[utoipa::path(
    get,
    path = "/internal/v1/secrets/{secret_id}/versions/{version}/material",
    operation_id = "get_secret_version_material",
    tag = "internal",
    summary = "Fetch the encrypted material of a secret version (gateway only; no plaintext)",
    params(
        ("secret_id" = Uuid, Path, description = "Secret id"),
        ("version" = u32, Path, description = "Version number, starting at 1", minimum = 1),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    responses(
        (status = 200, description = "Ciphertext, wrapped data key and key id", body = SecretVersionMaterial),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn material(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath((secret_id, version)): ApiPath<(Uuid, u32)>,
) -> Result<Json<SecretVersionMaterial>, ApiError> {
    // Stored versions are 1..=i32::MAX; anything else cannot exist.
    let stored = i32::try_from(version)
        .ok()
        .filter(|v| *v >= 1)
        .ok_or_else(ApiError::not_found)?;
    let org_id = org.org_id;
    // Security watch: a decoy's material is never served. The trip commits before the refusal.
    let decoy = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                if !crate::security::decoy::is_decoy(c, secret_id).await? {
                    return Ok::<_, sql::Error>(false);
                }
                crate::security::decoy::trip(
                    c,
                    org_id,
                    ls_audit::Actor::Service(ls_audit::service::GATEWAY),
                    secret_id,
                    ls_audit::Code::new("material"),
                    crate::security::decoy::Touch::FollowUp { same_actor: false },
                )
                .await?;
                Ok(true)
            })
        })
        .await?;
    if decoy {
        tracing::warn!(secret_id = %secret_id, "decoy material refused");
        return Err(ApiError::forbidden());
    }
    let material = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                // RLS limits the read to the bound org; the explicit org_id is belt and braces.
                // A sealed version's key_id is `seal:<seal key id>`; its seal key must be the secret's environment's.
                // A connection's typed-in token (`integration_credentials`) is read the same way, as version 1 of its
                // id, with the seal key it names: the workspace's (bound to the org's id). An id is a secret's or a token's, never both (the token's
                // store refuses a secret's id), and a secret comes first. A token is served only to a connection
                // that names it, or to the check that runs just before one is saved: an unused one is never opened.
                // An MCP server's sign-in (provider `mcp`) is served the same way: to an account, a client or a check.
                let row = sql::query(AssertSqlSafe(format!(
                    "SELECT * FROM ( \
                       SELECT 0 AS pick, v.ciphertext, v.wrapped_dek, v.key_id, \
                            k.environment_id AS seal_environment_id, k.wrap_key_id AS seal_wrap_key_id, \
                            k.wrapped_private_key AS seal_wrapped_private_key \
                       FROM secret_versions v \
                       JOIN secrets s ON s.org_id = v.org_id AND s.id = v.secret_id \
                       LEFT JOIN environment_seal_keys k ON k.org_id = v.org_id \
                            AND k.environment_id = s.environment_id AND 'seal:' || k.id::text = v.key_id \
                       WHERE v.org_id = $1 AND v.secret_id = $2 AND v.version = $3 \
                       UNION ALL \
                       SELECT 1, t.ciphertext, t.wrapped_dek, t.key_id, \
                            COALESCE(k.environment_id, k.org_id), k.wrap_key_id, k.wrapped_private_key \
                       FROM integration_credentials t \
                       LEFT JOIN environment_seal_keys k ON k.org_id = t.org_id \
                            AND 'seal:' || k.id::text = t.key_id \
                       WHERE t.org_id = $1 AND t.id = $2 AND $3 = 1 \
                         AND (EXISTS (SELECT 1 FROM integration_connections n \
                                      WHERE n.org_id = t.org_id AND {conn_names}) \
                              OR EXISTS (SELECT 1 FROM integration_checks k \
                                      WHERE k.org_id = t.org_id AND k.created_at > now() - interval '2 minutes' \
                                        AND {check_names}) \
                              OR (t.provider = 'mcp' AND ( \
                                  EXISTS (SELECT 1 FROM mcp_server_accounts a \
                                          WHERE a.org_id = t.org_id AND a.credential_id = t.id) \
                                  OR EXISTS (SELECT 1 FROM mcp_oauth_clients o \
                                          WHERE o.org_id = t.org_id AND o.secret_credential_id = t.id) \
                                  OR EXISTS (SELECT 1 FROM mcp_server_checks h \
                                          WHERE h.org_id = t.org_id AND h.oauth_credential_id = t.id \
                                            AND h.created_at > now() - interval '2 minutes')))) \
                     ) m ORDER BY pick LIMIT 1",
                    conn_names = super::integrations::names_token("n.credentials"),
                    check_names = super::integrations::names_token("k.credentials"),
                )))
                .bind(org_id)
                .bind(secret_id)
                .bind(stored)
                .fetch_optional(c)
                .await?;
                one(row, |r| {
                    let ciphertext: Vec<u8> = r.try_get("ciphertext")?;
                    let wrapped_dek: Vec<u8> = r.try_get("wrapped_dek")?;
                    Ok(SecretVersionMaterial {
                        secret_id,
                        version,
                        key_id: r.try_get("key_id")?,
                        ciphertext: STANDARD.encode(ciphertext),
                        wrapped_dek: STANDARD.encode(wrapped_dek),
                        seal_key: match r.try_get::<Option<Uuid>, _>("seal_environment_id")? {
                            Some(environment_id) => Some(SealKeyMaterial {
                                environment_id,
                                wrap_key_id: r.try_get("seal_wrap_key_id")?,
                                wrapped_key: STANDARD
                                    .encode(r.try_get::<Vec<u8>, _>("seal_wrapped_private_key")?),
                            }),
                            None => None,
                        },
                    })
                })
            })
        })
        .await?;
    // Ids only: never the material.
    tracing::info!(
        secret_id = %secret_id,
        version = version,
        "secret version material served"
    );
    Ok(Json(material))
}

#[cfg(test)]
mod mcp_upstream_call_tests;
