//! Service accounts: the identity of a CI job, a server or Terraform (ci-and-terminal-secrets.md, slice R1).
//!
//! One is neither a user nor an agent. These routes manage the account itself, for owners and admins; how it signs in
//! and what it may do are separate, so a new account can do nothing. No agent can make one: the routes take a signed-in
//! user, and no MCP tool offers them.
//!
//! Every change appends an audit event in its own transaction. An account's name never goes to the ledger.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{CreateErrors, DeleteErrors, ListErrors, ReadErrors, WriteErrors};
use super::{Page, PageParams, Paged, all, created, one, utc, utc_opt};
use crate::app::AppState;
use crate::audit;
use crate::auth::OrgBinding;
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, PgRow, Row};
use crate::plans::{self, Counted};
use crate::problem::ApiError;

/// An identity for a CI job, a server or Terraform.
#[derive(Debug, Serialize, ToSchema)]
pub struct ServiceAccount {
    #[schema(value_type = String, example = "svc_4Hq2Lm8Xw1Zt9B")]
    pub id: Uuid,
    pub name: String,
    pub created_by: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    /// When it last signed in; null until it first does.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub last_used_at: Option<OffsetDateTime>,
    /// Since when it is paused; null while it works.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub paused_at: Option<OffsetDateTime>,
}

/// The one thing a caller chooses about the account itself.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceAccountName {
    /// Unique in the workspace, at most 200 characters.
    pub name: String,
}

macro_rules! cols {
    () => {
        "id, name, created_by, created_at, last_used_at, paused_at"
    };
}

fn view(r: &PgRow) -> sql::Result<ServiceAccount> {
    Ok(ServiceAccount {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        created_by: r.try_get("created_by")?,
        created_at: utc(r, "created_at")?,
        last_used_at: utc_opt(r, "last_used_at")?,
        paused_at: utc_opt(r, "paused_at")?,
    })
}

fn name_conflict(e: sql::Error) -> ApiError {
    let unique = e
        .as_database_error()
        .is_some_and(|d| d.kind() == sqlx_core::error::ErrorKind::UniqueViolation);
    if unique {
        ApiError::conflict("a service account with this name exists")
    } else {
        e.into()
    }
}

#[utoipa::path(
    post,
    path = "/v1/service-accounts",
    operation_id = "create_service_account",
    tag = "service-accounts",
    summary = "Create a service account",
    description = "An identity for a CI job, a server or Terraform. It can do nothing until it is given a way to sign in and access.",
    request_body = ServiceAccountName,
    responses(
        (status = 201, description = "Created", body = ServiceAccount,
            headers(("Location" = String, description = "URL of the new account"))),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<ServiceAccountName>,
) -> Result<Response, ApiError> {
    org.require(Permission::ServiceAccountsManage)?;
    super::validate_name(&input.name)?;
    let account = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                plans::room(c, org.org_id, Counted::ServiceAccounts).await?;
                let row = sql::query(concat!(
                    "INSERT INTO service_accounts (org_id, name, created_by) VALUES ($1, $2, $3) RETURNING ",
                    cols!()
                ))
                .bind(org.org_id)
                .bind(input.name.trim())
                .bind(org.user)
                .fetch_one(&mut *c)
                .await
                .map_err(name_conflict)?;
                let account = view(&row)?;
                record(c, &org, ls_audit::kind::SERVICE_ACCOUNT_CREATED, account.id).await?;
                Ok::<_, ApiError>(account)
            })
        })
        .await?;
    Ok(created(
        format!("/v1/service-accounts/{}", account.id),
        account,
    ))
}

#[utoipa::path(
    get,
    path = "/v1/service-accounts",
    operation_id = "list_service_accounts",
    tag = "service-accounts",
    summary = "List service accounts",
    params(PageParams),
    responses(
        (status = 200, description = "A page of service accounts", body = Paged<ServiceAccount>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(params): ApiQuery<PageParams>,
) -> Result<Json<Paged<ServiceAccount>>, ApiError> {
    org.require(Permission::ServiceAccountsManage)?;
    let page: Page = params.resolve()?;
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows = sql::query(concat!(
                    "SELECT ",
                    cols!(),
                    " FROM service_accounts WHERE ($1::uuid IS NULL OR id > $1) ORDER BY id LIMIT $2"
                ))
                .bind(page.after)
                .bind(page.fetch())
                .fetch_all(c)
                .await?;
                all(&rows, view)
            })
        })
        .await?;
    Ok(Json(Paged::new(rows, page, |a| a.id)))
}

#[utoipa::path(
    get,
    path = "/v1/service-accounts/{service_account_id}",
    operation_id = "get_service_account",
    tag = "service-accounts",
    summary = "Get a service account",
    params(("service_account_id" = Uuid, Path, description = "Service account id")),
    responses((status = 200, description = "OK", body = ServiceAccount), ReadErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_one(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<ServiceAccount>, ApiError> {
    org.require(Permission::ServiceAccountsManage)?;
    let account = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let row = sql::query(concat!(
                    "SELECT ",
                    cols!(),
                    " FROM service_accounts WHERE id = $1"
                ))
                .bind(id)
                .fetch_optional(c)
                .await?;
                one(row, view)
            })
        })
        .await?;
    Ok(Json(account))
}

#[utoipa::path(
    patch,
    path = "/v1/service-accounts/{service_account_id}",
    operation_id = "rename_service_account",
    tag = "service-accounts",
    summary = "Rename a service account",
    params(("service_account_id" = Uuid, Path, description = "Service account id")),
    request_body = ServiceAccountName,
    responses((status = 200, description = "Renamed", body = ServiceAccount), WriteErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn rename(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<ServiceAccountName>,
) -> Result<Json<ServiceAccount>, ApiError> {
    org.require(Permission::ServiceAccountsManage)?;
    super::validate_name(&input.name)?;
    let account = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let row = sql::query(concat!(
                    "UPDATE service_accounts SET name = $2 WHERE id = $1 RETURNING ",
                    cols!()
                ))
                .bind(id)
                .bind(input.name.trim())
                .fetch_optional(&mut *c)
                .await
                .map_err(name_conflict)?;
                let account = one(row, view)?;
                record(c, &org, ls_audit::kind::SERVICE_ACCOUNT_RENAMED, id).await?;
                Ok::<_, ApiError>(account)
            })
        })
        .await?;
    Ok(Json(account))
}

#[utoipa::path(
    put,
    path = "/v1/service-accounts/{service_account_id}/pause",
    operation_id = "pause_service_account",
    tag = "service-accounts",
    summary = "Pause a service account: it can neither sign in nor use a token it has",
    params(("service_account_id" = Uuid, Path, description = "Service account id")),
    responses((status = 200, description = "Paused", body = ServiceAccount), WriteErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn pause(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<ServiceAccount>, ApiError> {
    set_paused(&state, org, id, true).await.map(Json)
}

#[utoipa::path(
    delete,
    path = "/v1/service-accounts/{service_account_id}/pause",
    operation_id = "resume_service_account",
    tag = "service-accounts",
    summary = "Let a paused service account work again",
    params(("service_account_id" = Uuid, Path, description = "Service account id")),
    responses((status = 200, description = "Resumed", body = ServiceAccount), WriteErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn resume(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<ServiceAccount>, ApiError> {
    set_paused(&state, org, id, false).await.map(Json)
}

/// Pausing twice keeps the first time, and only a real change is recorded.
async fn set_paused(
    state: &AppState,
    org: OrgBinding,
    id: Uuid,
    paused: bool,
) -> Result<ServiceAccount, ApiError> {
    org.require(Permission::ServiceAccountsManage)?;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let row = sql::query(concat!(
                    "UPDATE service_accounts SET paused_at = CASE WHEN $2 THEN now() END \
                     WHERE id = $1 AND (paused_at IS NULL) = $2 RETURNING ",
                    cols!()
                ))
                .bind(id)
                .bind(paused)
                .fetch_optional(&mut *c)
                .await?;
                if let Some(row) = row {
                    let kind = if paused {
                        ls_audit::kind::SERVICE_ACCOUNT_PAUSED
                    } else {
                        ls_audit::kind::SERVICE_ACCOUNT_RESUMED
                    };
                    record(c, &org, kind, id).await?;
                    return Ok(view(&row)?);
                }
                let row = sql::query(concat!(
                    "SELECT ",
                    cols!(),
                    " FROM service_accounts WHERE id = $1"
                ))
                .bind(id)
                .fetch_optional(c)
                .await?;
                one(row, view)
            })
        })
        .await
}

#[utoipa::path(
    delete,
    path = "/v1/service-accounts/{service_account_id}",
    operation_id = "delete_service_account",
    tag = "service-accounts",
    summary = "Delete a service account, with its ways to sign in and its access",
    params(("service_account_id" = Uuid, Path, description = "Service account id")),
    responses((status = 204, description = "Deleted"), DeleteErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn delete(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    org.require(Permission::ServiceAccountsManage)?;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let n = sql::query("DELETE FROM service_accounts WHERE id = $1")
                    .bind(id)
                    .execute(&mut *c)
                    .await?
                    .rows_affected();
                let status = super::deleted_or_404(n)?;
                record(c, &org, ls_audit::kind::SERVICE_ACCOUNT_DELETED, id).await?;
                Ok::<_, ApiError>(status)
            })
        })
        .await
}

async fn record(
    c: &mut PgConnection,
    org: &OrgBinding,
    kind: ls_audit::Code,
    id: Uuid,
) -> Result<(), ApiError> {
    audit::append(
        c,
        org.org_id,
        &audit::service_account_changed(kind, org.actor(), id),
    )
    .await?;
    Ok(())
}
