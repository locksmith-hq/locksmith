//! The marks of stored versions (gateway only, `/internal/v1`): which versions have none yet, and keeping those the
//! gateway made. What a mark is: migration 0176 and `services/gateway/src/scan_match.rs`.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::extract::{ApiJson, ApiQuery};
use super::reseal::{VersionRef, active_xwing};
use super::responses::{InternalReadErrors, InternalWriteErrors};
use crate::app::AppState;
use crate::auth::ServiceOrgBinding;
use crate::db::sql::{self, Row};
use crate::problem::{ApiError, Problem};

/// How many versions one call lists, and one takes the marks of.
pub const BATCH: usize = 100;

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct MarkKey {
    /// The workspace's seal key the marks are made with.
    key_id: Uuid,
}

/// Versions with no mark of the key yet: the newest version of each secret first.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScanMarksPending {
    pub items: Vec<VersionRef>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct VersionMark {
    pub secret_id: Uuid,
    pub version: i32,
    /// HMAC-SHA-256 of the value under a key only the gateway has, base64. Null for a value that is not compared.
    #[serde(default)]
    #[schema(content_encoding = "base64")]
    pub mark: Option<String>,
    /// The version could not be opened now: list it again in an hour.
    #[serde(default)]
    pub retry: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct VersionMarks {
    /// The workspace's active seal key.
    pub key_id: Uuid,
    #[schema(max_items = 100)]
    pub items: Vec<VersionMark>,
}

#[utoipa::path(
    get,
    path = "/internal/v1/scan-marks/pending",
    operation_id = "list_scan_marks_pending",
    tag = "internal",
    summary = "List stored versions that secret scanning cannot compare yet (gateway only)",
    params(
        MarkKey,
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    responses(
        (status = 200, description = "Up to 100 versions, current ones first", body = ScanMarksPending),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn pending(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiQuery(MarkKey { key_id }): ApiQuery<MarkKey>,
) -> Result<Json<ScanMarksPending>, ApiError> {
    let org_id = org.org_id;
    let items = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let rows = sql::query(
                    "SELECT v.secret_id, v.version FROM secret_versions v \
                     WHERE v.org_id = $1 AND NOT EXISTS ( \
                         SELECT 1 FROM secret_marks m WHERE m.org_id = v.org_id AND m.secret_id = v.secret_id \
                            AND m.version = v.version AND m.key_id = $2 \
                            AND coalesce(m.retry_at > now(), true)) \
                     ORDER BY EXISTS ( \
                         SELECT 1 FROM secret_versions n WHERE n.org_id = v.org_id AND n.secret_id = v.secret_id \
                            AND n.version > v.version), v.created_at DESC, v.secret_id, v.version \
                     LIMIT $3",
                )
                .bind(org_id)
                .bind(key_id)
                .bind(BATCH as i64)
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
    Ok(Json(ScanMarksPending { items }))
}

#[utoipa::path(
    put,
    path = "/internal/v1/scan-marks",
    operation_id = "put_scan_marks",
    tag = "internal",
    summary = "Keep the marks of stored versions (gateway only)",
    description = "`409` when the key is not the workspace's active seal key. A version deleted meanwhile is left out.",
    params(("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for")),
    request_body = VersionMarks,
    responses(
        (status = 204, description = "Kept"),
        (status = 409, description = "Not the workspace's active seal key", body = Problem, content_type = "application/problem+json"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn store(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<VersionMarks>,
) -> Result<StatusCode, ApiError> {
    if input.items.len() > BATCH {
        return Err(ApiError::validation("`items` must hold at most 100"));
    }
    let (mut secrets, mut versions, mut marks, mut retries) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for i in input.items {
        let mark = i
            .mark
            .map(|m| B64.decode(m).ok().filter(|b| b.len() == 32).ok_or(()))
            .transpose()
            .map_err(|()| ApiError::validation("`mark` must be 32 bytes, base64"))?;
        if i.retry && mark.is_some() {
            return Err(ApiError::validation(
                "a version with a `mark` is not tried again",
            ));
        }
        retries.push(i.retry);
        secrets.push(i.secret_id);
        versions.push(i.version);
        marks.push(mark);
    }
    let (org_id, key_id) = (org.org_id, input.key_id);
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                if active_xwing(c, org_id).await?.map(|k| k.key_id) != Some(key_id) {
                    return Err(ApiError::conflict(
                        "the key is not the workspace's active seal key",
                    ));
                }
                sql::query(
                    "INSERT INTO secret_marks (org_id, secret_id, version, key_id, mark, retry_at) \
                     SELECT DISTINCT ON (v.secret_id, v.version) v.org_id, v.secret_id, v.version, $2, x.mark, \
                            CASE WHEN x.retry THEN now() + interval '1 hour' END \
                     FROM unnest($3::uuid[], $4::int[], $5::bytea[], $6::bool[]) \
                          x (secret_id, version, mark, retry) \
                     JOIN secret_versions v ON v.org_id = $1 AND v.secret_id = x.secret_id AND v.version = x.version \
                     ON CONFLICT (org_id, secret_id, version) \
                     DO UPDATE SET key_id = excluded.key_id, mark = excluded.mark, retry_at = excluded.retry_at, \
                         created_at = now()",
                )
                .bind(org_id)
                .bind(key_id)
                .bind(secrets)
                .bind(versions)
                .bind(marks)
                .bind(retries)
                .execute(c)
                .await?;
                Ok::<_, ApiError>(StatusCode::NO_CONTENT)
            })
        })
        .await
}
