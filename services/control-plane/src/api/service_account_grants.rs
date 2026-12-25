//! What a service account may read (ci-and-terminal-secrets.md, "Service accounts").
//!
//! Reading a stored value is never part of a role: it is given here, for one secret or for every secret of one
//! environment, and it ends after at most 6 months. Giving it again renews it. Those who manage the project give and
//! remove it, as they do production access. Giving takes a user's own console session with a fresh second step, so no
//! agent can make itself, or anything else, a reader. Removing asks for no code: it must always be quick.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::access_grants::{Target, check_expiry, require_manager, target_exists};
use super::extract::{ApiJson, ApiPath};
use super::responses::{CreateErrors, DeleteErrors, ReadErrors};
use super::{all, created, exists_or_404, utc};
use crate::app::AppState;
use crate::audit::{self, ServiceGrantFacts};
use crate::auth::{HumanSession, OrgBinding};
use crate::db::sql::{self, PgConnection, PgRow, Row};
use crate::policy::{self, SERVICE_GRANT_LIFETIME};
use crate::problem::{ApiError, Problem};
use crate::second_step;

/// Most grants of one account. A list is never cut short.
const MAX_GRANTS: i64 = 200;
const GIVE_IN_CONSOLE: &str =
    "What a service account may read is given in the console. Sign in there to give it.";

/// The values of one secret, or of every secret of one environment, which a service account may read.
#[derive(Debug, Serialize, ToSchema)]
pub struct ServiceAccountGrant {
    #[schema(value_type = String, example = "sag_4Hq2Lm8Xw1Zt9B")]
    pub id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    /// The one secret; null for every secret of the environment, later ones included.
    pub secret_id: Option<Uuid>,
    /// Whether the environment's restricted secrets come with it.
    pub includes_restricted: bool,
    pub created_by: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub expires_at: OffsetDateTime,
    /// Not expired.
    pub active: bool,
}

/// Every grant of a service account on the projects the caller manages.
#[derive(Debug, Serialize, ToSchema)]
pub struct ServiceAccountGrants {
    pub items: Vec<ServiceAccountGrant>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewServiceAccountGrant {
    pub project_id: Uuid,
    pub environment_id: Uuid,
    /// One secret of the environment. Omit for every secret of it, later ones included.
    #[serde(default)]
    pub secret_id: Option<Uuid>,
    /// Also the environment's restricted secrets, which are left out otherwise. Only without `secret_id`: a secret that
    /// is named is always covered.
    #[serde(default)]
    pub includes_restricted: bool,
    /// When it ends (RFC 3339): in the future, and at most 6 months from now, which is also what an omitted one means.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
}

macro_rules! cols {
    () => {
        "id, project_id, environment_id, secret_id, includes_restricted, created_by, created_at, expires_at, \
         expires_at > now() AS active"
    };
}

fn view(r: &PgRow) -> sql::Result<ServiceAccountGrant> {
    Ok(ServiceAccountGrant {
        id: r.try_get("id")?,
        project_id: r.try_get("project_id")?,
        environment_id: r.try_get("environment_id")?,
        secret_id: r.try_get("secret_id")?,
        includes_restricted: r.try_get("includes_restricted")?,
        created_by: r.try_get("created_by")?,
        created_at: utc(r, "created_at")?,
        expires_at: utc(r, "expires_at")?,
        active: r.try_get("active")?,
    })
}

#[utoipa::path(
    post,
    path = "/v1/service-accounts/{service_account_id}/grants",
    operation_id = "give_service_account_grant",
    tag = "service-accounts",
    summary = "Let a service account read one secret or a whole environment (workspace owners and admins, project admins)",
    description = "Takes a user signed in to the console, with a recent second step. Giving the same secret or environment again renews it and replaces what it allows.",
    params(("service_account_id" = Uuid, Path, description = "Service account id")),
    request_body = NewServiceAccountGrant,
    responses(
        (status = 201, description = "Given", body = ServiceAccountGrant),
        (status = 404, description = "No such account, project, environment or secret",
            body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "The account has too many grants",
            body = Problem, content_type = "application/problem+json"),
        CreateErrors,
    ),
    security(("bearer" = []))
)]
pub async fn give(
    State(state): State<AppState>,
    org: OrgBinding,
    session: HumanSession,
    ApiPath(account): ApiPath<Uuid>,
    ApiJson(input): ApiJson<NewServiceAccountGrant>,
) -> Result<Response, ApiError> {
    check_expiry(input.expires_at)?;
    if input.secret_id.is_some() && input.includes_restricted {
        return Err(ApiError::validation(
            "`includes_restricted` is for a whole environment; a named secret is always covered",
        ));
    }
    // Read before the transaction, and answered only to who may give it.
    let confirmed = match second_step::from_console(&state, &session, GIVE_IN_CONSOLE) {
        Ok(()) => second_step::require_step_up(&state, &session).await,
        refused => refused,
    };
    let access = state.access(org);
    let given = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                require_manager(c, &access, input.project_id).await?;
                let target = Target {
                    project_id: input.project_id,
                    environment_id: Some(input.environment_id),
                    secret_id: input.secret_id,
                };
                if !target_exists(c, &target).await? {
                    return Err(ApiError::not_found());
                }
                confirmed?;
                // Locked, so that two grants given at once are both counted.
                exists_or_404(
                    &mut *c,
                    sql::query_scalar("SELECT 1 FROM service_accounts WHERE id = $1 FOR UPDATE")
                        .bind(account),
                )
                .await?;
                upsert(c, &org, account, &input).await
            })
        })
        .await?;
    Ok(created(
        format!("/v1/service-accounts/{account}/grants/{}", given.id),
        given,
    ))
}

async fn upsert(
    c: &mut PgConnection,
    org: &OrgBinding,
    account: Uuid,
    input: &NewServiceAccountGrant,
) -> Result<ServiceAccountGrant, ApiError> {
    let too_long: bool = sql::query_scalar("SELECT coalesce($1 > now() + $2::interval, false)")
        .bind(input.expires_at)
        .bind(SERVICE_GRANT_LIFETIME)
        .fetch_one(&mut *c)
        .await?;
    if too_long {
        return Err(ApiError::validation(
            "`expires_at` must be at most 6 months from now",
        ));
    }
    let row = sql::query(concat!(
        "INSERT INTO service_account_grants \
         (org_id, service_account_id, project_id, environment_id, secret_id, includes_restricted, created_by, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, coalesce($8, now() + $9::interval)) \
         ON CONFLICT ON CONSTRAINT service_account_grants_target_key DO UPDATE SET \
           includes_restricted = EXCLUDED.includes_restricted, created_by = EXCLUDED.created_by, \
           created_at = now(), expires_at = EXCLUDED.expires_at \
         RETURNING ",
        cols!()
    ))
    .bind(org.org_id)
    .bind(account)
    .bind(input.project_id)
    .bind(input.environment_id)
    .bind(input.secret_id)
    .bind(input.includes_restricted)
    .bind(org.user)
    .bind(input.expires_at)
    .bind(SERVICE_GRANT_LIFETIME)
    .fetch_one(&mut *c)
    .await?;
    let given = view(&row)?;
    let has: i64 = sql::query_scalar(
        "SELECT count(*) FROM service_account_grants WHERE service_account_id = $1",
    )
    .bind(account)
    .fetch_one(&mut *c)
    .await?;
    if has > MAX_GRANTS {
        return Err(ApiError::unprocessable(
            "a service account has at most 200 grants: give it a whole environment instead",
        ));
    }
    let kind = ls_audit::kind::SERVICE_ACCOUNT_READ_GIVEN;
    record(c, org, kind, account, &given).await?;
    Ok(given)
}

#[utoipa::path(
    get,
    path = "/v1/service-accounts/{service_account_id}/grants",
    operation_id = "list_service_account_grants",
    tag = "service-accounts",
    summary = "What a service account may read, on the projects the caller manages (expired grants included)",
    params(("service_account_id" = Uuid, Path, description = "Service account id")),
    responses((status = 200, description = "OK", body = ServiceAccountGrants), ReadErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(account): ApiPath<Uuid>,
) -> Result<Json<ServiceAccountGrants>, ApiError> {
    let access = state.access(org);
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                exists_or_404(
                    &mut *c,
                    sql::query_scalar("SELECT 1 FROM service_accounts WHERE id = $1").bind(account),
                )
                .await?;
                let scope = access.scope(c).await?;
                let rows = sql::query(concat!(
                    "SELECT ",
                    cols!(),
                    " FROM service_account_grants WHERE service_account_id = $1 ORDER BY id"
                ))
                .bind(account)
                .fetch_all(c)
                .await?;
                let mut items = all(&rows, view)?;
                items
                    .retain(|g| policy::manages_production(&access.caller(), &scope, g.project_id));
                Ok::<_, ApiError>(items)
            })
        })
        .await?;
    Ok(Json(ServiceAccountGrants { items }))
}

#[utoipa::path(
    delete,
    path = "/v1/service-accounts/{service_account_id}/grants/{grant_id}",
    operation_id = "remove_service_account_grant",
    tag = "service-accounts",
    summary = "Stop a service account reading a secret or an environment (workspace owners and admins, project admins)",
    params(
        ("service_account_id" = Uuid, Path, description = "Service account id"),
        ("grant_id" = Uuid, Path, description = "Grant id"),
    ),
    responses((status = 204, description = "Removed"), DeleteErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn remove(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((account, id)): ApiPath<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let access = state.access(org);
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let row = sql::query(concat!(
                    "DELETE FROM service_account_grants WHERE id = $1 AND service_account_id = $2 RETURNING ",
                    cols!()
                ))
                .bind(id)
                .bind(account)
                .fetch_optional(&mut *c)
                .await?;
                let gone = super::one(row, view)?;
                // A refusal rolls the delete back.
                require_manager(c, &access, gone.project_id).await?;
                let kind = ls_audit::kind::SERVICE_ACCOUNT_READ_REMOVED;
                record(c, &org, kind, account, &gone).await?;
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
    g: &ServiceAccountGrant,
) -> Result<(), ApiError> {
    let facts = ServiceGrantFacts {
        account,
        project_id: g.project_id,
        environment_id: g.environment_id,
        secret_id: g.secret_id,
        includes_restricted: g.includes_restricted,
        expires_at: g.expires_at,
    };
    let event = audit::service_account_read_changed(kind, org.actor(), &facts);
    audit::append(c, org.org_id, &event).await?;
    Ok(())
}
