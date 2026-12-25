//! Exporting the value of every secret in a workspace (locksmith-roadmap `docs/design/no-secrets-on-the-computer.md`).
//!
//! 1. `smith export --workspace` makes a key pair in its memory and sends the public half
//!    (`POST /v1/workspace-exports`). It gets a code to show, and nothing else.
//! 2. The same user approves that export in the console, where they see the same code. That takes the console's own
//!    session and a two-factor code entered in the last 10 minutes: a token on the user's computer, which a program there
//!    could use, is never enough.
//! 3. The command then reads the values a page at a time (`POST /v1/workspace-exports/{id}/read`), for
//!    [`READ_FOR`]. Each is as it is stored, its data key sealed by the gateway to the command's public key
//!    ([`crate::read_rewrap`]). This API sees no value.
//!
//! - Owners and admins only ([`Permission::WorkspaceExport`]), on every plan. No hold stops it, and no agent, API key or
//!   service account can call it.
//! - Every secret is in the audit log before its value leaves: when that cannot be written, nothing is returned.
//! - Decoys are left out: they hold nothing of the user's.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_audit::{Code, event::kind};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use utoipa::ToSchema;
use uuid::Uuid;

use super::agents::no_store;
use super::extract::{ApiJson, ApiPath};
use super::responses::{InternalWriteErrors, ReadErrors, WriteErrors};
use crate::app::AppState;
use crate::audit;
use crate::auth::{HumanSession, OrgBinding, ServiceOrgBinding};
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, Row};
use crate::problem::{ApiError, Kind, Problem};
use crate::project_access::Access;
use crate::public_id::to_ref;
use crate::read_rewrap::{MAX_READ, ReadVersion};
use crate::second_step;
use crate::share_rewrap::LINK_PUBLIC_KEY_LEN;

/// How long an export waits for its approval.
const APPROVE_WITHIN: Duration = Duration::minutes(10);
/// How long an approved export can be read.
const READ_FOR: Duration = Duration::minutes(15);
/// Most sealed bytes in one page, past its first secret. A page is one answer, and the cloud's API answers at most 6 MB.
const MAX_PAGE_BYTES: i64 = 2 * 1024 * 1024;
const APPROVE_IN_CONSOLE: &str = "An export is approved in the console only.";
/// 32 letters and digits, none easily taken for another.
const CODE_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewWorkspaceExport {
    /// The X-Wing public key, in base64, that every value is sealed to.
    pub public_key: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExportState {
    /// It waits for the user's approval in the console.
    Waiting,
    Approved,
    Denied,
    /// It was not approved in time, a newer one took its place, or its time to be read is over.
    Expired,
}

/// One ask to export every value of the workspace. It holds no value.
#[derive(Debug, Serialize, ToSchema)]
pub struct WorkspaceExport {
    pub id: Uuid,
    /// The command shows it and the console shows it: approve only when they are the same.
    #[schema(example = "K7QF-2MXD")]
    pub code: String,
    pub state: ExportState,
    /// How many secrets with a value it would export now.
    pub item_count: i64,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    /// When it can no longer be approved, or once approved, no longer read.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub expires_at: OffsetDateTime,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadWorkspaceExport {
    /// `next` of the page before. Omit for the first page.
    #[serde(default)]
    pub after: Option<Uuid>,
}

/// One secret's newest value. Only the command that asked can open it.
#[derive(Debug, Serialize, ToSchema)]
pub struct ExportedSecret {
    pub project: String,
    pub environment: String,
    pub name: String,
    /// What the value is bound to, for the envelope. Not a public id.
    pub bind_ref: String,
    pub version: u32,
    pub ciphertext: String,
    /// The value's data key, sealed to the export's public key.
    pub wrapped_dek: String,
}

/// A secret with no value to export.
#[derive(Debug, Serialize, ToSchema)]
pub struct ExportLeftOut {
    pub project: String,
    pub environment: String,
    pub name: String,
    /// `no_value` (none was saved yet), `cloud_role` or `dynamic` (Locksmith stores no value for these).
    #[schema(example = "no_value")]
    pub reason: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct WorkspaceExportPage {
    /// What the values are bound to, for the envelope. Not a public id.
    pub org_ref: String,
    pub items: Vec<ExportedSecret>,
    pub left_out: Vec<ExportLeftOut>,
    /// Send it as `after` for the next page. Null on the last one.
    #[schema(required = true)]
    pub next: Option<Uuid>,
}

/// Which versions the gateway is about to seal.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportConfirmation {
    pub items: Vec<ReadVersion>,
}

/// The only key those versions may be sealed to.
#[derive(Debug, Serialize, ToSchema)]
pub struct ExportKey {
    pub public_key: String,
}

fn new_code() -> Result<String, ApiError> {
    let random = ls_crypto::SecretKey32::random().map_err(|_| ApiError::bare(Kind::Internal))?;
    let mut code: String = random.expose()[..8]
        .iter()
        .map(|b| char::from(CODE_ALPHABET[usize::from(b % 32)]))
        .collect();
    code.insert(4, '-');
    Ok(code)
}

/// The caller's own export; anyone else's does not exist.
async fn find(
    c: &mut PgConnection,
    access: &Access,
    id: Uuid,
    user: Uuid,
) -> Result<WorkspaceExport, ApiError> {
    let r = sql::query(
        "SELECT code, created_at, expires_at, CASE WHEN denied_at IS NOT NULL THEN 'denied' \
           WHEN expires_at <= now() THEN 'expired' WHEN approved_at IS NOT NULL THEN 'approved' ELSE 'waiting' END AS state \
         FROM workspace_exports WHERE id = $1 AND user_id = $2",
    )
    .bind(id)
    .bind(user)
    .fetch_optional(&mut *c)
    .await?
    .ok_or_else(ApiError::not_found)?;
    let may = access.reach(c).await?.readable();
    let all = may.is_none();
    let may = may.unwrap_or_default();
    let secrets: i64 = sql::query_scalar(
        "SELECT count(*) FROM secrets s WHERE s.kind = 'standard' \
           AND ($1 OR s.project_id = ANY($2) OR s.environment_id = ANY($3) OR s.id = ANY($4)) \
           AND EXISTS (SELECT 1 FROM secret_versions v WHERE v.org_id = s.org_id AND v.secret_id = s.id)",
    )
    .bind(all)
    .bind(may.projects)
    .bind(may.environments)
    .bind(may.secrets)
    .fetch_one(&mut *c)
    .await?;
    Ok(WorkspaceExport {
        id,
        code: r.try_get("code")?,
        state: match r.try_get("state")? {
            "waiting" => ExportState::Waiting,
            "approved" => ExportState::Approved,
            "denied" => ExportState::Denied,
            _ => ExportState::Expired,
        },
        item_count: secrets,
        created_at: r.try_get("created_at")?,
        expires_at: r.try_get("expires_at")?,
    })
}

#[utoipa::path(
    post,
    path = "/v1/workspace-exports",
    operation_id = "start_workspace_export",
    tag = "workspace-exports",
    summary = "Ask to export the value of every secret",
    description = "For owners and admins, on every plan and during any hold. Gives nothing until the same user approves it in the console, within 10 minutes. A newer ask replaces the user's older one that still waits.",
    request_body = NewWorkspaceExport,
    responses((status = 201, description = "It waits for approval", body = WorkspaceExport), WriteErrors),
    security(("bearer" = []))
)]
pub async fn start(
    State(state): State<AppState>,
    org: OrgBinding,
    s: HumanSession,
    ApiJson(input): ApiJson<NewWorkspaceExport>,
) -> Result<(StatusCode, Json<WorkspaceExport>), ApiError> {
    org.require(Permission::WorkspaceExport)?;
    let key = B64
        .decode(input.public_key.as_bytes())
        .ok()
        .filter(|k| k.len() == LINK_PUBLIC_KEY_LEN)
        .ok_or_else(|| ApiError::validation("`public_key` is not an X-Wing public key"))?;
    let code = new_code()?;
    let access = state.access(org);
    let made = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                sql::query(
                    "UPDATE workspace_exports SET expires_at = now() WHERE org_id = $1 AND user_id = $2 \
                       AND approved_at IS NULL AND denied_at IS NULL AND expires_at > now()",
                )
                .bind(org.org_id)
                .bind(s.user_id)
                .execute(&mut *c)
                .await?;
                let id: Uuid = sql::query_scalar(
                    "INSERT INTO workspace_exports (org_id, user_id, public_key, code, expires_at) \
                     VALUES ($1, $2, $3, $4, now() + $5) RETURNING id",
                )
                .bind(org.org_id)
                .bind(s.user_id)
                .bind(&key)
                .bind(&code)
                .bind(APPROVE_WITHIN)
                .fetch_one(&mut *c)
                .await?;
                record(c, org, kind::WORKSPACE_EXPORT_REQUESTED, id).await?;
                find(c, &access, id, s.user_id).await
            })
        })
        .await?;
    Ok((StatusCode::CREATED, Json(made)))
}

async fn record(
    c: &mut PgConnection,
    org: OrgBinding,
    what: Code,
    export: Uuid,
) -> Result<(), ApiError> {
    let event = audit::workspace_export(what, org.actor(), org.org_id, export);
    audit::append(c, org.org_id, &event).await?;
    Ok(())
}

#[utoipa::path(
    get,
    path = "/v1/workspace-exports/{export_id}",
    operation_id = "get_workspace_export",
    tag = "workspace-exports",
    summary = "Where an export of the workspace stands",
    description = "Only for the user who asked for it.",
    params(("export_id" = Uuid, Path, description = "Export id")),
    responses((status = 200, description = "OK", body = WorkspaceExport), ReadErrors),
    security(("bearer" = []))
)]
pub async fn get(
    State(state): State<AppState>,
    org: OrgBinding,
    s: HumanSession,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<WorkspaceExport>, ApiError> {
    org.require(Permission::WorkspaceExport)?;
    let access = state.access(org);
    let found = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { find(c, &access, id, s.user_id).await })
        })
        .await?;
    Ok(Json(found))
}

fn over() -> ApiError {
    ApiError::new(
        Kind::Conflict,
        "This export no longer waits for an answer. Run the command again.",
    )
}

/// Approves or denies a waiting export.
async fn decide(
    state: &AppState,
    org: OrgBinding,
    user: Uuid,
    id: Uuid,
    approve: bool,
) -> Result<WorkspaceExport, ApiError> {
    let access = state.access(org);
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let n = sql::query(
                    "UPDATE workspace_exports SET \
                       approved_at = CASE WHEN $3 THEN now() END, \
                       denied_at = CASE WHEN NOT $3 THEN now() END, \
                       expires_at = CASE WHEN $3 THEN now() + $4 ELSE expires_at END \
                     WHERE id = $1 AND user_id = $2 AND approved_at IS NULL AND denied_at IS NULL \
                       AND expires_at > now()",
                )
                .bind(id)
                .bind(user)
                .bind(approve)
                .bind(READ_FOR)
                .execute(&mut *c)
                .await?
                .rows_affected();
                if n == 0 {
                    // Not theirs is not found; theirs is over.
                    find(c, &access, id, user).await?;
                    return Err(over());
                }
                let what = if approve {
                    kind::WORKSPACE_EXPORT_APPROVED
                } else {
                    kind::WORKSPACE_EXPORT_DENIED
                };
                record(c, org, what, id).await?;
                find(c, &access, id, user).await
            })
        })
        .await
}

#[utoipa::path(
    post,
    path = "/v1/workspace-exports/{export_id}/approve",
    operation_id = "approve_workspace_export",
    tag = "workspace-exports",
    summary = "Approve your export of the workspace",
    description = "In the console only, by the user who asked, with a code entered in the last 10 minutes (`403` step-up-required). The command that asked can then read the values for 15 minutes. `409` when it no longer waits.",
    params(("export_id" = Uuid, Path, description = "Export id")),
    responses((status = 200, description = "Approved", body = WorkspaceExport), WriteErrors),
    security(("bearer" = []))
)]
pub async fn approve(
    State(state): State<AppState>,
    org: OrgBinding,
    s: HumanSession,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<WorkspaceExport>, ApiError> {
    org.require(Permission::WorkspaceExport)?;
    second_step::from_console(&state, &s, APPROVE_IN_CONSOLE)?;
    second_step::require_step_up(&state, &s).await?;
    let done = decide(&state, org, s.user_id, id, true).await?;
    tracing::info!(org_id = %org.org_id, user_id = %s.user_id, export_id = %id, "workspace export approved");
    Ok(Json(done))
}

#[utoipa::path(
    post,
    path = "/v1/workspace-exports/{export_id}/deny",
    operation_id = "deny_workspace_export",
    tag = "workspace-exports",
    summary = "Deny your export of the workspace",
    description = "It can never be approved or read after this. `409` when it no longer waits.",
    params(("export_id" = Uuid, Path, description = "Export id")),
    responses((status = 200, description = "Denied", body = WorkspaceExport), WriteErrors),
    security(("bearer" = []))
)]
pub async fn deny(
    State(state): State<AppState>,
    org: OrgBinding,
    s: HumanSession,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<WorkspaceExport>, ApiError> {
    org.require(Permission::WorkspaceExport)?;
    let done = decide(&state, org, s.user_id, id, false).await?;
    Ok(Json(done))
}

/// One secret with a value, by name.
#[derive(Debug, PartialEq, Eq)]
struct Item {
    project: String,
    environment: String,
    name: String,
    at: ReadVersion,
}

struct Page {
    items: Vec<Item>,
    left_out: Vec<ExportLeftOut>,
    next: Option<Uuid>,
}

/// The secrets after `after`, by what the user may read at this moment.
async fn page(
    c: &mut PgConnection,
    access: &Access,
    after: Option<Uuid>,
) -> Result<Page, ApiError> {
    let may = access.reach(c).await?.readable();
    let all = may.is_none();
    let may = may.unwrap_or_default();
    let rows = sql::query(
        "SELECT s.id, s.name, s.kind, p.name AS project, e.name AS environment, v.version, \
                sum(coalesce(octet_length(v.ciphertext), 0)) OVER (ORDER BY s.id) AS bytes \
         FROM (SELECT * FROM secrets WHERE ($1::uuid IS NULL OR id > $1) AND kind <> 'honey' \
                 AND ($2 OR project_id = ANY($3) OR environment_id = ANY($4) OR id = ANY($5)) \
               ORDER BY id LIMIT $6) s \
         JOIN projects p ON p.org_id = s.org_id AND p.id = s.project_id \
         JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
         LEFT JOIN LATERAL (SELECT version, ciphertext FROM secret_versions \
              WHERE org_id = s.org_id AND secret_id = s.id ORDER BY version DESC LIMIT 1) v ON true \
         ORDER BY s.id",
    )
    .bind(after)
    .bind(all)
    .bind(may.projects)
    .bind(may.environments)
    .bind(may.secrets)
    .bind(i64::try_from(MAX_READ + 1).unwrap_or(i64::MAX))
    .fetch_all(&mut *c)
    .await?;
    let mut page = Page {
        items: Vec::new(),
        left_out: Vec::new(),
        next: None,
    };
    let mut last = None;
    for (n, r) in rows.iter().enumerate() {
        if n == MAX_READ || (n > 0 && r.try_get::<i64, _>("bytes")? > MAX_PAGE_BYTES) {
            page.next = last;
            break;
        }
        let secret_id: Uuid = r.try_get("id")?;
        last = Some(secret_id);
        let (project, environment, name) = (
            r.try_get("project")?,
            r.try_get("environment")?,
            r.try_get("name")?,
        );
        let version = r
            .try_get::<Option<i32>, _>("version")?
            .and_then(|v| u32::try_from(v).ok());
        let reason = match (r.try_get("kind")?, version) {
            ("standard", Some(version)) => {
                page.items.push(Item {
                    project,
                    environment,
                    name,
                    at: ReadVersion { secret_id, version },
                });
                continue;
            }
            ("standard", None) => "no_value",
            (other, _) => other,
        };
        page.left_out.push(ExportLeftOut {
            project,
            environment,
            name,
            reason: reason.to_owned(),
        });
    }
    Ok(page)
}

/// Refuses an export that cannot be read now.
async fn require_approved(c: &mut PgConnection, id: Uuid, user: Uuid) -> Result<(), ApiError> {
    let open: bool = sql::query_scalar(
        "SELECT approved_at IS NOT NULL AND denied_at IS NULL AND expires_at > now() \
         FROM workspace_exports WHERE id = $1 AND user_id = $2",
    )
    .bind(id)
    .bind(user)
    .fetch_optional(c)
    .await?
    .ok_or_else(ApiError::not_found)?;
    if open {
        Ok(())
    } else {
        Err(ApiError::new(
            Kind::Conflict,
            "This export is not approved, or its time is over.",
        ))
    }
}

fn try_again() -> ApiError {
    ApiError::new(
        Kind::Unavailable,
        "Locksmith could not prepare these secrets. Try again.",
    )
}

#[utoipa::path(
    post,
    path = "/v1/workspace-exports/{export_id}/read",
    operation_id = "read_workspace_export",
    tag = "workspace-exports",
    summary = "The values of an approved export, sealed to its key",
    description = "A page of at most 100 secrets, only for the user who asked and only once they approved it. Each value is as it is stored, with its data key sealed to the export's public key, so only the command that asked can open it. Every secret of the page is in the audit log before the answer leaves. `409` when it is not approved or its time is over.",
    params(("export_id" = Uuid, Path, description = "Export id")),
    request_body = ReadWorkspaceExport,
    responses(
        (status = 200, description = "A page, sealed", body = WorkspaceExportPage,
            headers(("Cache-Control" = String, description = "`no-store`"))),
        WriteErrors,
    ),
    security(("bearer" = []))
)]
pub async fn read(
    State(state): State<AppState>,
    org: OrgBinding,
    s: HumanSession,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<ReadWorkspaceExport>,
) -> Result<Response, ApiError> {
    org.require(Permission::WorkspaceExport)?;
    let (user, after) = (s.user_id, input.after);
    let access = state.access(org);
    let found = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                require_approved(c, id, user).await?;
                page(c, &access, after).await
            })
        })
        .await?;
    let keys = if found.items.is_empty() {
        Vec::new()
    } else {
        let items = found.items.iter().map(|i| i.at).collect();
        let rewrap = state.read_rewrap().ok_or_else(try_again)?;
        rewrap
            .rewrap_export(org.org_id, id, items)
            .await
            .map_err(|e| {
                tracing::warn!(reason = e.reason(), org_id = %org.org_id, export_id = %id, "secrets could not be sealed for an export");
                try_again()
            })?
    };
    let count = found.items.len();
    let access = state.access(org);
    let answer = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                require_approved(c, id, user).await?;
                // Nothing may have changed while the gateway sealed.
                if page(c, &access, after).await?.items != found.items
                    || keys.len() != found.items.len()
                {
                    return Err(try_again());
                }
                hand_out(c, org, id, found, keys).await
            })
        })
        .await?;
    tracing::info!(org_id = %org.org_id, user_id = %user, export_id = %id, count, "secrets exported");
    Ok(no_store(Json(answer).into_response()))
}

/// Writes every secret of the page to the audit log and gives the sealed values.
async fn hand_out(
    c: &mut PgConnection,
    org: OrgBinding,
    export: Uuid,
    found: Page,
    keys: Vec<Vec<u8>>,
) -> Result<WorkspaceExportPage, ApiError> {
    let ids: Vec<Uuid> = found.items.iter().map(|i| i.at.secret_id).collect();
    let versions: Vec<i64> = found.items.iter().map(|i| i.at.version.into()).collect();
    let sealed: Vec<Vec<u8>> = sql::query_scalar(
        "SELECT v.ciphertext FROM unnest($2::uuid[], $3::bigint[]) WITH ORDINALITY x (secret_id, version, n) \
         JOIN secret_versions v ON v.org_id = $1 AND v.secret_id = x.secret_id AND v.version = x.version \
         ORDER BY x.n",
    )
    .bind(org.org_id)
    .bind(&ids)
    .bind(&versions)
    .fetch_all(&mut *c)
    .await?;
    if sealed.len() != ids.len() {
        return Err(try_again());
    }
    for i in &found.items {
        let event = audit::secret_exported(org.actor(), export, i.at.secret_id, i.at.version);
        audit::append(c, org.org_id, &event).await?;
    }
    let items = found
        .items
        .into_iter()
        .zip(sealed)
        .zip(keys)
        .map(|((i, ciphertext), key)| ExportedSecret {
            project: i.project,
            environment: i.environment,
            name: i.name,
            bind_ref: to_ref(i.at.secret_id),
            version: i.at.version,
            ciphertext: B64.encode(ciphertext),
            wrapped_dek: B64.encode(key),
        })
        .collect();
    Ok(WorkspaceExportPage {
        org_ref: to_ref(org.org_id),
        items,
        left_out: found.left_out,
        next: found.next,
    })
}

#[utoipa::path(
    post,
    path = "/internal/v1/workspace-exports/{export_id}/confirm",
    operation_id = "confirm_workspace_export",
    tag = "internal",
    summary = "The key an approved export's values are sealed to (gateway only)",
    params(
        ("export_id" = Uuid, Path, description = "Export id"),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    request_body = ExportConfirmation,
    responses(
        (status = 200, description = "It is approved, and every version is one of the workspace's", body = ExportKey),
        (status = 404, description = "It is not approved, its time is over, or a version is not one to export",
            body = Problem, content_type = "application/problem+json"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn confirm(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<ExportConfirmation>,
) -> Result<Json<ExportKey>, ApiError> {
    if input.items.is_empty() || input.items.len() > MAX_READ {
        return Err(ApiError::validation("`items` takes 1 to 100 versions"));
    }
    let org_id = org.org_id;
    let key: Vec<u8> = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let ids: Vec<Uuid> = input.items.iter().map(|i| i.secret_id).collect();
                let versions: Vec<i64> = input.items.iter().map(|i| i.version.into()).collect();
                let key: Option<Vec<u8>> = sql::query_scalar(
                    "SELECT x.public_key FROM workspace_exports x \
                     JOIN memberships m ON m.org_id = x.org_id AND m.user_id = x.user_id \
                     WHERE x.org_id = $1 AND x.id = $2 AND x.approved_at IS NOT NULL AND x.denied_at IS NULL \
                       AND x.expires_at > now() \
                       AND cardinality($3::uuid[]) = (SELECT count(*) \
                         FROM unnest($3::uuid[], $4::bigint[]) AS i (secret_id, version) \
                         JOIN secrets s ON s.org_id = $1 AND s.id = i.secret_id AND s.kind = 'standard' \
                         JOIN secret_versions v ON v.org_id = $1 AND v.secret_id = s.id AND v.version = i.version)",
                )
                .bind(org_id)
                .bind(id)
                .bind(&ids)
                .bind(&versions)
                .fetch_optional(c)
                .await?;
                key.ok_or_else(ApiError::not_found)
            })
        })
        .await?;
    Ok(Json(ExportKey {
        public_key: B64.encode(key),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_is_easy_to_compare_and_not_repeated() {
        let codes: std::collections::HashSet<String> =
            (0..50).map(|_| new_code().unwrap()).collect();
        assert_eq!(codes.len(), 50);
        for code in codes {
            let (a, b) = code.split_once('-').unwrap();
            assert!(a.len() == 4 && b.len() == 4, "{code}");
            assert!(!code.contains(['I', 'O', '0', '1']), "{code}");
        }
    }
}
