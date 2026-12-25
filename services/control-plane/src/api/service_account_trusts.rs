//! The trusts of a service account: which CI job, run or workload may sign in as it (ci-and-terminal-secrets.md, "What
//! a trust must pin"). The rules are in [`crate::service_trust`]; signing in is `POST /v1/service-account-tokens`.
//!
//! A trust is not changed, it is replaced, so the audit log says what could sign in at any time. Whoever a trust lets
//! in reads what the account was given, so adding one takes a user's own console session with a fresh second step, as
//! giving a secret does ([`super::service_account_grants`]). Removing asks for no code.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath};
use super::responses::{CreateErrors, DeleteErrors, ReadErrors};
use super::{all, created, exists_or_404, utc, utc_opt};
use crate::app::AppState;
use crate::audit;
use crate::auth::{HumanSession, OrgBinding};
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, PgRow, Row};
use crate::problem::{ApiError, Kind, Problem};
use crate::second_step;
use crate::service_trust::Trusted;
use crate::workload;

/// Most trusts of one account.
const MAX_TRUSTS: i64 = 20;
const ADD_IN_CONSOLE: &str =
    "Ways to sign in to a service account are added in the console. Sign in there to add one.";

/// One way for a service account to sign in.
#[derive(Debug, Serialize, ToSchema)]
pub struct ServiceAccountTrust {
    #[schema(value_type = String, example = "sat_4Hq2Lm8Xw1Zt9B")]
    pub id: Uuid,
    /// Who may sign in.
    pub trusted: Trusted,
    /// The address whose keys sign the identity tokens.
    pub issuer: String,
    /// The audience the job must ask its platform to put in the identity token: this server's own address.
    pub audience: String,
    /// `lst_...`: what the job sends to say which trust it signs in through. Not a secret.
    pub handle: String,
    pub created_by: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    /// When it was last signed in through; null until it first is.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub last_used_at: Option<OffsetDateTime>,
}

/// Every trust of a service account.
#[derive(Debug, Serialize, ToSchema)]
pub struct ServiceAccountTrusts {
    pub items: Vec<ServiceAccountTrust>,
}

/// The audience of every identity token a service account signs in with: this server's own address. It is never a
/// setting of the trust, so a changed file in a pull request cannot collect a token for another server.
pub(super) fn audience(state: &AppState) -> Option<String> {
    state.agent_oauth().map(|o| o.job_audience())
}

fn own_address(state: &AppState) -> Result<String, ApiError> {
    audience(state).ok_or_else(|| {
        ApiError::new(
            Kind::Unavailable,
            "this server does not know its own address (LOCKSMITH_CONSOLE_URL)",
        )
    })
}

macro_rules! cols {
    () => {
        "id, org_id, spec::text AS spec, issuer, created_by, created_at, last_used_at"
    };
}

fn view(r: &PgRow, audience: &str) -> sql::Result<ServiceAccountTrust> {
    let id: Uuid = r.try_get("id")?;
    Ok(ServiceAccountTrust {
        id,
        trusted: spec(r)?,
        issuer: r.try_get("issuer")?,
        audience: audience.to_owned(),
        handle: workload::encode_trust_handle(r.try_get("org_id")?, id),
        created_by: r.try_get("created_by")?,
        created_at: utc(r, "created_at")?,
        last_used_at: utc_opt(r, "last_used_at")?,
    })
}

/// The stored description of who may sign in.
pub(super) fn spec(r: &PgRow) -> sql::Result<Trusted> {
    serde_json::from_str(r.try_get::<&str, _>("spec")?).map_err(|e| sql::Error::Decode(e.into()))
}

async fn account_or_404(c: &mut PgConnection, id: Uuid) -> Result<(), ApiError> {
    exists_or_404(
        c,
        // Locked, so that two trusts added at once are both counted.
        sql::query_scalar("SELECT 1 FROM service_accounts WHERE id = $1 FOR UPDATE").bind(id),
    )
    .await
}

#[utoipa::path(
    post,
    path = "/v1/service-accounts/{service_account_id}/trusts",
    operation_id = "create_service_account_trust",
    tag = "service-accounts",
    summary = "Let a CI job, run or workload sign in as a service account",
    description = "Takes a user signed in to the console, with a recent second step. Every value is exact: a pattern is refused. A trust for a CI platform names an environment or one branch, never a repository alone.",
    params(("service_account_id" = Uuid, Path, description = "Service account id")),
    request_body = Trusted,
    responses(
        (status = 201, description = "Created", body = ServiceAccountTrust),
        (status = 422, description = "Refused: it would let in more than one place, or the issuer is at a private address",
            body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "This server does not know its own address",
            body = Problem, content_type = "application/problem+json"),
        CreateErrors,
    ),
    security(("bearer" = []))
)]
pub async fn create(
    State(state): State<AppState>,
    org: OrgBinding,
    session: HumanSession,
    ApiPath(account): ApiPath<Uuid>,
    ApiJson(trusted): ApiJson<Trusted>,
) -> Result<Response, ApiError> {
    org.require(Permission::ServiceAccountsManage)?;
    // Whoever a trust lets in reads what the account was given, so it is guarded as giving is.
    second_step::from_console(&state, &session, ADD_IN_CONSOLE)?;
    let audience = own_address(&state)?;
    trusted.validate().map_err(ApiError::unprocessable)?;
    let issuer = trusted.issuer().map_err(ApiError::unprocessable)?;
    // A private or metadata address is refused here already; the sign-in refuses it too. Makes no HTTP request.
    if let Some(verifier) = state.workload_verifier() {
        verifier
            .issuers()
            .check_issuer_host(&issuer)
            .await
            .map_err(|_| ApiError::unprocessable("the issuer host is not an allowed address"))?;
    }
    second_step::require_step_up(&state, &session).await?;
    let stored = serde_json::to_string(&trusted).map_err(|_| ApiError::bare(Kind::Internal))?;
    let trust = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                account_or_404(c, account).await?;
                let has: i64 = sql::query_scalar(
                    "SELECT count(*) FROM service_account_trusts WHERE service_account_id = $1",
                )
                .bind(account)
                .fetch_one(&mut *c)
                .await?;
                if has >= MAX_TRUSTS {
                    return Err(ApiError::unprocessable(
                        "a service account has at most 20 trusts",
                    ));
                }
                let row = sql::query(concat!(
                    "INSERT INTO service_account_trusts \
                     (org_id, service_account_id, issuer, spec, created_by) \
                     VALUES ($1, $2, $3, $4::jsonb, $5) RETURNING ",
                    cols!()
                ))
                .bind(org.org_id)
                .bind(account)
                .bind(&issuer)
                .bind(stored)
                .bind(org.user)
                .fetch_one(&mut *c)
                .await?;
                let trust = view(&row, &audience)?;
                let kind = ls_audit::kind::SERVICE_ACCOUNT_TRUST_ADDED;
                record(c, &org, kind, account, trust.id, &issuer).await?;
                Ok::<_, ApiError>(trust)
            })
        })
        .await?;
    Ok(created(
        format!("/v1/service-accounts/{account}/trusts/{}", trust.id),
        trust,
    ))
}

#[utoipa::path(
    get,
    path = "/v1/service-accounts/{service_account_id}/trusts",
    operation_id = "list_service_account_trusts",
    tag = "service-accounts",
    summary = "List who may sign in as a service account",
    params(("service_account_id" = Uuid, Path, description = "Service account id")),
    responses(
        (status = 200, description = "OK", body = ServiceAccountTrusts),
        (status = 503, description = "This server does not know its own address",
            body = Problem, content_type = "application/problem+json"),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(account): ApiPath<Uuid>,
) -> Result<Json<ServiceAccountTrusts>, ApiError> {
    org.require(Permission::ServiceAccountsManage)?;
    let audience = own_address(&state)?;
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                exists_or_404(
                    &mut *c,
                    sql::query_scalar("SELECT 1 FROM service_accounts WHERE id = $1").bind(account),
                )
                .await?;
                let rows = sql::query(concat!(
                    "SELECT ",
                    cols!(),
                    " FROM service_account_trusts WHERE service_account_id = $1 ORDER BY id"
                ))
                .bind(account)
                .fetch_all(c)
                .await?;
                all(&rows, |r| view(r, &audience))
            })
        })
        .await?;
    Ok(Json(ServiceAccountTrusts { items }))
}

#[utoipa::path(
    delete,
    path = "/v1/service-accounts/{service_account_id}/trusts/{trust_id}",
    operation_id = "delete_service_account_trust",
    tag = "service-accounts",
    summary = "Stop a CI job, run or workload signing in as a service account",
    params(
        ("service_account_id" = Uuid, Path, description = "Service account id"),
        ("trust_id" = Uuid, Path, description = "Trust id"),
    ),
    responses((status = 204, description = "Deleted"), DeleteErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn delete(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((account, id)): ApiPath<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    org.require(Permission::ServiceAccountsManage)?;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let issuer: Option<String> = sql::query_scalar(
                    "DELETE FROM service_account_trusts WHERE id = $1 AND service_account_id = $2 \
                     RETURNING issuer",
                )
                .bind(id)
                .bind(account)
                .fetch_optional(&mut *c)
                .await?;
                let issuer = issuer.ok_or_else(ApiError::not_found)?;
                let kind = ls_audit::kind::SERVICE_ACCOUNT_TRUST_REMOVED;
                record(c, &org, kind, account, id, &issuer).await?;
                Ok::<_, ApiError>(StatusCode::NO_CONTENT)
            })
        })
        .await
}

async fn record(
    c: &mut PgConnection,
    org: &OrgBinding,
    kind: ls_audit::Code,
    account: Uuid,
    trust: Uuid,
    issuer: &str,
) -> Result<(), ApiError> {
    let event = audit::service_account_trust_changed(kind, org.actor(), account, trust, issuer);
    audit::append(c, org.org_id, &event).await?;
    Ok(())
}
