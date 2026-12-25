//! "Restore this version" on one secret (point-in-time recovery P1; RC-2, RC-5). Free on every plan: it is plain
//! version history, the same as saving an old value again.
//!
//! - `POST /v1/projects/{p}/environments/{e}/secrets/{s}/versions/{version}/restore`: a person with write access to
//!   the secret asks for `version` back. The newest version stays where it is: the value of `version` becomes a new
//!   version on top, so reads keep taking the newest version and nothing is rewritten. This API records the request
//!   (`version_restores`) and asks the gateway to do it ([`crate::version_restore`]); it answers with the new
//!   version's metadata.
//! - `GET /internal/v1/version-restores/{restore_id}` (gateway only): the secret, its environment, and the two
//!   version numbers, while the request waits for its version and for [`RESEAL_WINDOW_SECS`] at most.
//! - `PUT /internal/v1/version-restores/{restore_id}` (gateway only): store the re-sealed value as the new version,
//!   with the ledger event, in one transaction. The data key must be sealed to the environment's active X-Wing key,
//!   and the version must still be the next one.
//!
//! The value, its data key and the seal private key never reach this API: it stores two sealed blobs.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use tracing::Instrument as _;
use utoipa::ToSchema;
use uuid::Uuid;

use super::created;
use super::extract::{ApiJson, ApiPath};
use super::reseal::{ResealedDek, active_xwing, check as check_wrapped};
use super::responses::{InternalReadErrors, InternalWriteErrors, VersionWriteErrors};
use super::versions::{self, SecretVersion};
use crate::app::AppState;
use crate::audit;
use crate::auth::{OrgBinding, ServiceOrgBinding};
use crate::db::sql::{self, Row};
use crate::problem::{ApiError, Kind, Problem};
use crate::secret_changes::{self, Ask, Place, Written};
use crate::version_restore::ResealError;

/// How long the gateway may take to pick a request up.
pub const RESEAL_WINDOW_SECS: i64 = 60;
/// A0-7 header: magic "LS" | format 1 | alg_id | key_id(16).
const HEADER_LEN: usize = 20;
/// Header, nonce and tag around an empty payload.
const MIN_PAYLOAD: usize = 48;
const ALG_AES_256_GCM: u8 = 1;
const MAX_CIPHERTEXT_CHARS: usize = 100_000;

#[utoipa::path(
    post,
    path = "/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/versions/{version}/restore",
    operation_id = "restore_secret_version",
    tag = "secrets",
    summary = "Bring back an older version's value as the newest version (the value is never returned)",
    description = "The older version's value becomes a new version on top; no version is changed or removed. The gateway re-seals the value, so the server never sees it. `409` when `version` is already the newest one.",
    params(
        ("project_id" = Uuid, Path, description = "Project id"),
        ("environment_id" = Uuid, Path, description = "Environment id"),
        ("secret_id" = Uuid, Path, description = "Secret id"),
        ("version" = i32, Path, description = "The version to bring back", minimum = 1),
    ),
    responses(
        (status = 201, description = "Created; the new version's metadata only", body = SecretVersion, headers(("Location" = String, description = "URL of the secret's versions"))),
        VersionWriteErrors,
        (status = 403, description = "Email verification required, not allowed, or `approval-required`: the environment's changes need approval, so this one was saved and waits (`change_id`)", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "`version` is already the newest one, or the secret changed meanwhile", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn restore(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((project_id, environment_id, secret_id, version)): ApiPath<(Uuid, Uuid, Uuid, i32)>,
) -> Result<Response, ApiError> {
    // A setup gap, not a failed write: answered before the flow starts, as on the server-side write.
    let Some(reseal) = state.version_reseal().cloned() else {
        return Err(ApiError::new(
            Kind::Unavailable,
            "Restoring a version needs the gateway, and this server is not connected to one.",
        ));
    };
    // secret.write (ls-flows), as on every other write: a server error is a failure, a caller error a refusal.
    let flow = ls_flows::catalog::SECRET_WRITE.start();
    let result = async move {
        let org_id = org.org_id;
        let actor = org.actor();
        let access = state.access(org);
        // 1. The request, with the version it will become.
        let written = state
            .db()
            .with_org(org, move |c| {
                Box::pin(async move {
                    access
                        .require_secret_write(c, project_id, environment_id, secret_id)
                        .await?;
                    let newest: Option<i32> = sql::query_scalar(
                        "SELECT (SELECT max(v.version) FROM secret_versions v \
                                 WHERE v.org_id = s.org_id AND v.secret_id = s.id) \
                         FROM secrets s WHERE s.id = $1 AND s.project_id = $2 AND s.environment_id = $3 \
                         FOR UPDATE OF s",
                    )
                    .bind(secret_id)
                    .bind(project_id)
                    .bind(environment_id)
                    .fetch_optional(&mut *c)
                    .await?
                    .ok_or_else(ApiError::not_found)?;
                    let newest = newest.unwrap_or(0);
                    if version < 1 || version > newest {
                        return Err(ApiError::not_found());
                    }
                    if version == newest {
                        return Err(ApiError::conflict("This is already the current version."));
                    }
                    // Security watch: touching a decoy names who did; the gateway then refuses its material.
                    if crate::security::decoy::is_decoy(c, secret_id).await? {
                        crate::security::decoy::trip(
                            c,
                            org_id,
                            actor,
                            secret_id,
                            ls_audit::kind::SECRET_VERSION_CREATED,
                            crate::security::decoy::Touch::Direct,
                        )
                        .await?;
                    }
                    if secret_changes::required(c, environment_id).await? {
                        let at = Place {
                            project_id,
                            environment_id,
                            secret_id,
                        };
                        let ask = Ask::Restore {
                            from: version,
                            to: newest + 1,
                        };
                        return Ok(Written::Held(secret_changes::hold(c, org, at, ask).await?));
                    }
                    let id: Uuid = sql::query_scalar(
                        "INSERT INTO version_restores (org_id, project_id, environment_id, secret_id, \
                             from_version, to_version, requested_by, requested_by_account) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
                    )
                    .bind(org_id)
                    .bind(project_id)
                    .bind(environment_id)
                    .bind(secret_id)
                    .bind(version)
                    .bind(newest + 1)
                    .bind(org.user)
                    .bind(org.held.service_account())
                    .fetch_one(&mut *c)
                    .await?;
                    Ok::<_, ApiError>(Written::Done((id, newest + 1)))
                })
            })
            .await?;
        let (restore_id, to_version) = written.or_refuse()?;

        // 2. The gateway opens the old version and stores the new one (it reads the request back from us).
        if let Err(e) = reseal.reseal(org_id, restore_id).await {
            tracing::warn!(reason = e.reason(), secret_id = %secret_id, "version restore failed");
            return Err(match e {
                ResealError::Conflict => ApiError::conflict(
                    "The secret changed while this version was restored. Nothing was restored; try again.",
                ),
                ResealError::Setup | ResealError::Unavailable => ApiError::new(
                    Kind::Unavailable,
                    "Locksmith could not restore this version. Nothing changed; try again.",
                ),
            });
        }

        // 3. The version it stored.
        let stored = state
            .db()
            .with_org(org_id, move |c| {
                Box::pin(async move {
                    let row = sql::query(
                        "SELECT v.version, v.key_id, v.created_at FROM version_restores r \
                         JOIN secret_versions v ON v.org_id = r.org_id AND v.secret_id = r.secret_id \
                              AND v.version = r.to_version \
                         WHERE r.id = $1 AND r.stored_at IS NOT NULL",
                    )
                    .bind(restore_id)
                    .fetch_optional(&mut *c)
                    .await?
                    .ok_or_else(|| ApiError::bare(Kind::Internal))?;
                    Ok::<_, ApiError>(versions::from_row(secret_id, &row)?)
                })
            })
            .await?;
        tracing::info!(
            secret_id = %secret_id,
            version = to_version,
            restored_from = version,
            "secret version restored"
        );
        Ok::<Response, ApiError>(created(
            format!(
                "/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/versions"
            ),
            stored,
        ))
    }
    .instrument(flow.span().clone())
    .await;
    crate::flows::end_api(flow, &result);
    result
}

/// A waiting restore, as the gateway needs it. Ids and numbers only.
#[derive(Debug, Serialize, ToSchema)]
pub struct VersionRestoreTarget {
    pub restore_id: Uuid,
    /// The secret the new version is written to.
    pub secret_id: Uuid,
    /// The secret whose version is opened: `secret_id` itself for a restore, another secret for a copy (restore into
    /// a new project, migration 0120).
    pub from_secret_id: Uuid,
    /// Whose active X-Wing key the new data key is sealed to.
    pub environment_id: Uuid,
    /// The version whose value comes back.
    pub from_version: u32,
    /// The version it becomes: the payload and the data key are bound to this number.
    pub to_version: u32,
}

#[utoipa::path(
    get,
    path = "/internal/v1/version-restores/{restore_id}",
    operation_id = "get_version_restore_target",
    tag = "internal",
    summary = "A version restore waiting for the gateway to re-seal it (gateway only)",
    params(
        ("restore_id" = Uuid, Path, description = "Restore id"),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    responses(
        (status = 200, description = "The secret, its environment and both version numbers", body = VersionRestoreTarget),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn target(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(restore_id): ApiPath<Uuid>,
) -> Result<Json<VersionRestoreTarget>, ApiError> {
    let org_id = org.org_id;
    let target = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "SELECT secret_id, COALESCE(from_secret_id, secret_id) AS from_secret_id, environment_id, \
                            from_version, to_version FROM version_restores \
                     WHERE id = $1 AND org_id = $2 AND stored_at IS NULL \
                       AND created_at > now() - make_interval(secs => $3)",
                )
                .bind(restore_id)
                .bind(org_id)
                .bind(RESEAL_WINDOW_SECS as f64)
                .fetch_optional(c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let number = |col: &str| -> Result<u32, ApiError> {
                    u32::try_from(row.try_get::<i32, _>(col)?).map_err(|_| ApiError::not_found())
                };
                Ok::<_, ApiError>(VersionRestoreTarget {
                    restore_id,
                    secret_id: row.try_get("secret_id")?,
                    from_secret_id: row.try_get("from_secret_id")?,
                    environment_id: row.try_get("environment_id")?,
                    from_version: number("from_version")?,
                    to_version: number("to_version")?,
                })
            })
        })
        .await?;
    tracing::info!(restore_id = %restore_id, "version restore target served");
    Ok(Json(target))
}

/// The restored value, sealed by the gateway for the new version. Neither blob is secret.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RestoredVersion {
    /// The secret whose version the gateway opened. Required for a copy (`from_secret_id`), where it must be that
    /// source: a gateway that does not send it cannot copy, and its value is refused rather than stored.
    #[serde(default)]
    pub opened_secret_id: Option<Uuid>,
    /// The environment's active X-Wing seal key the data key was sealed to.
    pub key_id: Uuid,
    /// A0-7 `secret-payload` blob bound to the new version, base64.
    #[schema(max_length = 100000, content_encoding = "base64")]
    pub ciphertext: String,
    /// A0-7 `dek-wrap` blob with `alg_id` 4 (HPKE with X-Wing), 1188 bytes, base64.
    #[schema(max_length = 1600, content_encoding = "base64")]
    pub wrapped_dek: String,
}

pub(super) fn payload(ciphertext: &str) -> Result<Vec<u8>, ApiError> {
    let invalid = || ApiError::validation("`ciphertext` is not a sealed payload");
    if ciphertext.len() > MAX_CIPHERTEXT_CHARS {
        return Err(invalid());
    }
    B64.decode(ciphertext.as_bytes())
        .ok()
        .filter(|b| {
            b.len() >= MIN_PAYLOAD.max(HEADER_LEN) && b[..4] == [0x4c, 0x53, 1, ALG_AES_256_GCM]
        })
        .ok_or_else(invalid)
}

#[utoipa::path(
    put,
    path = "/internal/v1/version-restores/{restore_id}",
    operation_id = "put_restored_version",
    tag = "internal",
    summary = "Store a restored value as the secret's next version (gateway only)",
    description = "The data key must be sealed to the environment's active X-Wing key and the version must still be the next one: `409` otherwise. Stored once; the restore then no longer waits.",
    params(
        ("restore_id" = Uuid, Path, description = "Restore id"),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    request_body = RestoredVersion,
    responses(
        (status = 204, description = "Stored"),
        (status = 404, description = "No such restore waiting in the org", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The secret has a newer version, the key is not the environment's active X-Wing key, or a copy was opened from another secret than its source", body = Problem, content_type = "application/problem+json"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn store(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(restore_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<RestoredVersion>,
) -> Result<StatusCode, ApiError> {
    let ciphertext = payload(&input.ciphertext)?;
    let key_id = input.key_id;
    let opened = input.opened_secret_id;
    let wrapped_dek = check_wrapped(&ResealedDek {
        key_id,
        wrapped_dek: input.wrapped_dek,
    })?;
    let org_id = org.org_id;
    let (secret_id, to_version) = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "SELECT secret_id, from_secret_id, environment_id, from_version, to_version, requested_by, requested_by_account, \
                         change_id, approved_by FROM version_restores \
                     WHERE id = $1 AND org_id = $2 AND stored_at IS NULL \
                       AND created_at > now() - make_interval(secs => $3) \
                     FOR UPDATE",
                )
                .bind(restore_id)
                .bind(org_id)
                .bind(RESEAL_WINDOW_SECS as f64)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let secret_id: Uuid = row.try_get("secret_id")?;
                let environment_id: Uuid = row.try_get("environment_id")?;
                let from_version: i32 = row.try_get("from_version")?;
                let to_version: i32 = row.try_get("to_version")?;
                let asker = secret_changes::Asker::from_row(&row)?;
                let copied_from: Option<Uuid> = row.try_get("from_secret_id")?;
                if copied_from.is_some_and(|from| opened != Some(from)) {
                    return Err(ApiError::conflict(
                        "Locksmith did not open the source secret of this copy",
                    ));
                }
                // The lock gives concurrent writes to one secret consecutive versions.
                let next: i32 = sql::query_scalar(
                    "SELECT COALESCE((SELECT max(v.version) FROM secret_versions v \
                                      WHERE v.org_id = s.org_id AND v.secret_id = s.id), 0) + 1 \
                     FROM secrets s WHERE s.id = $1 AND s.environment_id = $2 FOR UPDATE OF s",
                )
                .bind(secret_id)
                .bind(environment_id)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                if next != to_version {
                    return Err(ApiError::conflict("the secret has a newer version"));
                }
                if active_xwing(c, environment_id).await?.map(|k| k.key_id) != Some(key_id) {
                    return Err(ApiError::conflict(
                        "the key is not the environment's active X-Wing seal key",
                    ));
                }
                // A restore that waited for approval: approved here, with the version it stores.
                if let Some(change) = row.try_get::<Option<Uuid>, _>("change_id")? {
                    let by: Option<Uuid> = row.try_get("approved_by")?;
                    secret_changes::approve_restored(c, org_id, change, by).await?;
                }
                sql::query(
                    "INSERT INTO secret_versions \
                     (org_id, secret_id, version, ciphertext, wrapped_dek, key_id) \
                     VALUES ($1, $2, $3, $4, $5, $6)",
                )
                .bind(org_id)
                .bind(secret_id)
                .bind(to_version)
                .bind(ciphertext)
                .bind(wrapped_dek)
                .bind(format!("seal:{key_id}"))
                .execute(&mut *c)
                .await?;
                sql::query("UPDATE version_restores SET stored_at = now() WHERE id = $1")
                    .bind(restore_id)
                    .execute(&mut *c)
                    .await?;
                // Who restored which version, in this transaction: a value is never saved unrecorded.
                let actor = asker.actor();
                let number = |v: i32| u32::try_from(v).map_err(|_| ApiError::bare(Kind::Internal));
                let event = match copied_from {
                    Some(source) => audit::secret_version_copied(
                        actor,
                        secret_id,
                        number(to_version)?,
                        source,
                        number(from_version)?,
                    ),
                    None => audit::secret_version_restored(
                        actor,
                        secret_id,
                        number(to_version)?,
                        number(from_version)?,
                    ),
                };
                audit::append(c, org_id, &event).await?;
                Ok::<_, ApiError>((secret_id, to_version))
            })
        })
        .await?;
    // Ids and numbers only: never the material.
    tracing::info!(
        restore_id = %restore_id,
        secret_id = %secret_id,
        version = to_version,
        "restored secret version stored"
    );
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_payload_must_be_an_aes_gcm_blob() {
        let mut ok = vec![0x4c, 0x53, 1, ALG_AES_256_GCM];
        ok.resize(64, 7);
        assert!(payload(&B64.encode(&ok)).is_ok());
        let mut short = ok.clone();
        short.truncate(MIN_PAYLOAD - 1);
        let mut hpke = ok.clone();
        hpke[3] = 4;
        for bad in [
            B64.encode(short),
            B64.encode(hpke),
            "not base64!".to_owned(),
            "A".repeat(MAX_CIPHERTEXT_CHARS + 4),
        ] {
            assert!(payload(&bad).is_err());
        }
    }
}
