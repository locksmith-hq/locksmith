//! Re-sealing browser-sealed data keys to post-quantum seal keys (gateway only, `/internal/v1`).
//!
//! A data key sealed in the browser before X-Wing is an A0-7 `alg_id` 3 blob: HPKE with X25519.
//! Someone who copies the table today could open it with a quantum computer later, so the gateway
//! (the only service whose KMS credential may unwrap a seal private key) re-seals each one to the
//! environment's X-Wing key, and this API stores the new blob in place of the old one:
//!
//! - `GET /internal/v1/reseal/pending`: up to [`PENDING_LIMIT`] of the org's versions still
//!   sealed with X25519 (ids only);
//! - `GET /internal/v1/environments/{environment_id}/reseal-key`: the environment's active X-Wing
//!   seal key with its private half still KMS-wrapped, made by the core first when the
//!   environment has none (an X25519 key is retired then, as on the public seal-key read);
//! - `PUT /internal/v1/secrets/{secret_id}/versions/{version}/wrapped-dek`: store the re-sealed
//!   data key. Only an `alg_id` 3 blob may become an `alg_id` 4 blob sealed to the environment's
//!   active X-Wing key; migration 0050 enforces the same in the database.
//!
//! The ciphertext never changes, and this API never sees a data key or a seal private key: the
//! gateway seals, and anything it sends that was sealed wrongly fails to open at the next read.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath};
use super::responses::{InternalReadErrors, InternalWriteErrors};
use super::sealed::store_provisioned;
use crate::app::AppState;
use crate::auth::ServiceOrgBinding;
use crate::db::sql::{self, Row};
use crate::problem::{ApiError, Kind, Problem};

/// How many pending versions one call lists.
pub const PENDING_LIMIT: i64 = 100;
/// A0-7 header: magic "LS" | format 1 | alg_id | key_id(16).
const HEADER_LEN: usize = 20;
const ALG_HPKE_X25519: i32 = 3;
const ALG_HPKE_XWING: u8 = 4;
/// header(20) || enc(32) || ct(32) || tag(16).
const X25519_WRAP_LEN: i32 = 100;
/// header(20) || enc(1120) || ct(32) || tag(16).
const XWING_WRAP_LEN: usize = 1188;
const XWING_PUBLIC_KEY_LEN: i32 = 1216;
const MAX_WRAPPED_CHARS: usize = 1600;

/// One secret version, by id.
#[derive(Debug, Serialize, ToSchema)]
pub struct VersionRef {
    pub secret_id: Uuid,
    pub version: i32,
}

/// The org's versions whose data key is still sealed with X25519, oldest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct ResealPending {
    pub items: Vec<VersionRef>,
}

#[utoipa::path(
    get,
    path = "/internal/v1/reseal/pending",
    operation_id = "list_reseal_pending",
    tag = "internal",
    summary = "List versions whose data key is still sealed with X25519 (gateway only)",
    params(("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for")),
    responses(
        (status = 200, description = "Up to 100 versions, oldest first", body = ResealPending),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn pending(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
) -> Result<Json<ResealPending>, ApiError> {
    let org_id = org.org_id;
    let items = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let rows = sql::query(
                    "SELECT secret_id, version FROM secret_versions \
                     WHERE org_id = $1 AND get_byte(wrapped_dek, 3) = $2 \
                       AND octet_length(wrapped_dek) = $3 \
                     ORDER BY created_at, secret_id, version LIMIT $4",
                )
                .bind(org_id)
                .bind(ALG_HPKE_X25519)
                .bind(X25519_WRAP_LEN)
                .bind(PENDING_LIMIT)
                .fetch_all(c)
                .await?;
                rows.iter()
                    .map(|r| {
                        Ok(VersionRef {
                            secret_id: r.try_get("secret_id")?,
                            version: r.try_get("version")?,
                        })
                    })
                    .collect::<Result<Vec<_>, ApiError>>()
            })
        })
        .await?;
    Ok(Json(ResealPending { items }))
}

/// An environment's active X-Wing seal key, with its private half still KMS-wrapped. Never the
/// key itself.
#[derive(Debug, Serialize, ToSchema)]
pub struct ResealKey {
    pub key_id: Uuid,
    /// The KMS binding of the private half is (org, environment, version 0).
    pub environment_id: Uuid,
    /// The KMS key the private half is wrapped under, e.g. `gateway:v1`.
    pub wrap_key_id: String,
    /// A0-7 `dek-wrap` blob of the private half (KMS-wrapped), standard base64 with padding.
    #[schema(content_encoding = "base64")]
    pub wrapped_key: String,
}

/// The active key if it is an X-Wing key; `Ok(None)` for none or an X25519 key.
pub(super) async fn active_xwing(
    c: &mut sql::PgConnection,
    environment_id: Uuid,
) -> Result<Option<ResealKey>, ApiError> {
    let row = sql::query(
        "SELECT id, wrap_key_id, wrapped_private_key FROM environment_seal_keys \
         WHERE environment_id = $1 AND status = 'active' AND octet_length(public_key) = $2",
    )
    .bind(environment_id)
    .bind(XWING_PUBLIC_KEY_LEN)
    .fetch_optional(c)
    .await?;
    row.map(|r| {
        Ok(ResealKey {
            key_id: r.try_get("id")?,
            environment_id,
            wrap_key_id: r.try_get("wrap_key_id")?,
            wrapped_key: B64.encode(r.try_get::<Vec<u8>, _>("wrapped_private_key")?),
        })
    })
    .transpose()
}

/// The environment's project, if the environment exists in the org.
async fn project_of(
    c: &mut sql::PgConnection,
    environment_id: Uuid,
) -> Result<Option<Uuid>, ApiError> {
    Ok(
        sql::query_scalar("SELECT project_id FROM environments WHERE id = $1 FOR SHARE")
            .bind(environment_id)
            .fetch_optional(c)
            .await?,
    )
}

#[utoipa::path(
    get,
    path = "/internal/v1/environments/{environment_id}/reseal-key",
    operation_id = "get_reseal_key",
    tag = "internal",
    summary = "The environment's X-Wing seal key, private half KMS-wrapped (gateway only)",
    description = "Made by the core first when the environment has no X-Wing key; an X25519 key is retired then, so versions sealed to it still open.",
    params(
        ("environment_id" = Uuid, Path, description = "Environment id"),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    responses(
        (status = 200, description = "The key, private half KMS-wrapped", body = ResealKey),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn key(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(environment_id): ApiPath<Uuid>,
) -> Result<Json<ResealKey>, ApiError> {
    let org_id = org.org_id;
    let (project_id, existing) = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let project = project_of(c, environment_id)
                    .await?
                    .ok_or_else(ApiError::not_found)?;
                Ok::<_, ApiError>((project, active_xwing(c, environment_id).await?))
            })
        })
        .await?;
    if let Some(key) = existing {
        return Ok(Json(key));
    }
    // As on the public read: the core is asked outside any transaction, and only a static label
    // of a failure is logged.
    let unavailable = || ApiError::new(Kind::Unavailable, "the key service is unavailable");
    let Some(source) = state.seal_keys() else {
        tracing::warn!("no seal key source is configured");
        return Err(unavailable());
    };
    let made = source
        .provision(org_id, environment_id)
        .await
        .map_err(|e| {
            tracing::warn!(reason = e.reason(), "seal key provisioning failed");
            unavailable()
        })?;
    let key = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                project_of(c, environment_id)
                    .await?
                    .filter(|p| *p == project_id)
                    .ok_or_else(ApiError::not_found)?;
                store_provisioned(c, org_id, project_id, environment_id, made).await?;
                active_xwing(c, environment_id)
                    .await?
                    .ok_or_else(|| ApiError::bare(Kind::Internal))
            })
        })
        .await?;
    Ok(Json(key))
}

/// A data key re-sealed by the gateway to the environment's X-Wing key.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ResealedDek {
    /// The X-Wing seal key it was sealed to (`ResealKey.key_id`).
    pub key_id: Uuid,
    /// A0-7 `dek-wrap` blob with `alg_id` 4 (HPKE with X-Wing), 1188 bytes, base64.
    #[schema(max_length = 1600, content_encoding = "base64")]
    pub wrapped_dek: String,
}

/// The decoded blob, if it is an `alg_id` 4 blob of the right length sealed to `key_id`.
pub(super) fn check(input: &ResealedDek) -> Result<Vec<u8>, ApiError> {
    let invalid = || ApiError::validation("`wrapped_dek` is not an X-Wing-sealed data key");
    if input.wrapped_dek.len() > MAX_WRAPPED_CHARS {
        return Err(invalid());
    }
    let blob = B64
        .decode(input.wrapped_dek.as_bytes())
        .map_err(|_| invalid())?;
    let header = blob.get(..HEADER_LEN).ok_or_else(invalid)?;
    if blob.len() != XWING_WRAP_LEN
        || header[..3] != [b'L', b'S', 1]
        || header[3] != ALG_HPKE_XWING
        || header[4..] != *input.key_id.as_bytes()
    {
        return Err(invalid());
    }
    Ok(blob)
}

#[utoipa::path(
    put,
    path = "/internal/v1/secrets/{secret_id}/versions/{version}/wrapped-dek",
    operation_id = "put_resealed_dek",
    tag = "internal",
    summary = "Store a data key re-sealed to the environment's X-Wing key (gateway only)",
    description = "Only a data key sealed with X25519 may be replaced, and only by one sealed to the environment's active X-Wing key. `409` when the version is already re-sealed or the active key changed.",
    params(
        ("secret_id" = Uuid, Path, description = "Secret id"),
        ("version" = i32, Path, description = "Version number, starting at 1", minimum = 1),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    request_body = ResealedDek,
    responses(
        (status = 204, description = "Stored"),
        (status = 404, description = "No such version in the org", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Already re-sealed, or the key is not the environment's active X-Wing key", body = Problem, content_type = "application/problem+json"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn store(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath((secret_id, version)): ApiPath<(Uuid, i32)>,
    ApiJson(input): ApiJson<ResealedDek>,
) -> Result<StatusCode, ApiError> {
    let blob = check(&input)?;
    let org_id = org.org_id;
    let key_id = input.key_id;
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "SELECT get_byte(v.wrapped_dek, 3) AS alg, octet_length(v.wrapped_dek) AS len, \
                            s.environment_id \
                     FROM secret_versions v \
                     JOIN secrets s ON s.org_id = v.org_id AND s.id = v.secret_id \
                     WHERE v.org_id = $1 AND v.secret_id = $2 AND v.version = $3 \
                     FOR UPDATE OF v",
                )
                .bind(org_id)
                .bind(secret_id)
                .bind(version)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let alg: i32 = row.try_get("alg")?;
                let len: i32 = row.try_get("len")?;
                let environment_id: Uuid = row.try_get("environment_id")?;
                if alg != ALG_HPKE_X25519 || len != X25519_WRAP_LEN {
                    return Err(ApiError::conflict(
                        "the version's data key is not sealed with X25519",
                    ));
                }
                let active = active_xwing(c, environment_id).await?;
                if active.map(|k| k.key_id) != Some(key_id) {
                    return Err(ApiError::conflict(
                        "the key is not the environment's active X-Wing seal key",
                    ));
                }
                sql::query(
                    "UPDATE secret_versions SET wrapped_dek = $4, key_id = $5 \
                     WHERE org_id = $1 AND secret_id = $2 AND version = $3",
                )
                .bind(org_id)
                .bind(secret_id)
                .bind(version)
                .bind(blob)
                .bind(format!("seal:{key_id}"))
                .execute(&mut *c)
                .await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    // Ids only: never the material.
    tracing::info!(
        secret.id = %secret_id,
        secret.version = version,
        "secret version data key re-sealed to X-Wing"
    );
    Ok(StatusCode::NO_CONTENT)
}
