//! The workspace's built-in policies and production access (owner decisions GP-1 to GP-7).
//!
//! `GET /v1/policies` lists every built-in policy with the workspace's state; an owner turns one
//! on or off with `PUT /v1/policies/{key}`. Production access on a project is given to one member
//! (`/v1/projects/{project_id}/production-access`) by the workspace's owners and admins or the
//! project's admins. Access given to a group is the paid build's (groups are Team); every build
//! lists and enforces it.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath};
use super::responses::{CreateErrors, DeleteErrors, ListErrors, ReadErrors, WriteErrors};
use super::{all, created, deleted_or_404, utc};
use crate::app::AppState;
use crate::audit;
use crate::auth::{OrgBinding, OrgRole};
use crate::db::sql::{self, Row};
use crate::policy::{self, PolicyKey};
use crate::problem::ApiError;
use crate::project_access::ProjectRole;
use crate::public_id::Kind as PublicKind;

/// One built-in policy and the workspace's state of it.
#[derive(Debug, Serialize, ToSchema)]
pub struct Policy {
    /// The policy's stable key.
    pub policy: PolicyKey,
    /// Whether the workspace enforces it now.
    pub enabled: bool,
    /// What the built-in default is (every policy ships on).
    pub default_enabled: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Policies {
    pub items: Vec<Policy>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyChange {
    pub enabled: bool,
}

#[utoipa::path(
    get,
    path = "/v1/policies",
    operation_id = "list_policies",
    tag = "policies",
    summary = "The workspace's built-in policies and whether each is on",
    responses(
        (status = 200, description = "OK", body = Policies),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<Policies>, ApiError> {
    let items = state
        .db()
        .with_org(org, move |c| Box::pin(policy::all(c)))
        .await?
        .into_iter()
        .map(|(policy, enabled)| Policy {
            policy,
            enabled,
            default_enabled: true,
        })
        .collect();
    Ok(Json(Policies { items }))
}

/// Turns one policy on or off for the workspace. Owners only (the owner of a personal workspace
/// included); with the dev org header there is no person, as for every dev-auth write.
#[utoipa::path(
    put,
    path = "/v1/policies/{key}",
    operation_id = "set_policy",
    tag = "policies",
    summary = "Turn one built-in policy on or off for the workspace (owners)",
    params(("key" = PolicyKey, Path, description = "The policy's key")),
    request_body = PolicyChange,
    responses(
        (status = 200, description = "OK", body = Policy),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn set(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key): ApiPath<String>,
    ApiJson(input): ApiJson<PolicyChange>,
) -> Result<Json<Policy>, ApiError> {
    let key = PolicyKey::parse(&key).ok_or_else(ApiError::not_found)?;
    if org.user.is_some() && !matches!(org.role, Some(OrgRole::Owner) | None) {
        return Err(ApiError::forbidden());
    }
    let enabled = input.enabled;
    let source = state.project_access();
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                sql::query(
                    "INSERT INTO policy_settings (org_id, policy_key, enabled, updated_by) \
                     VALUES ($1, $2, $3, $4) ON CONFLICT (org_id, policy_key) \
                     DO UPDATE SET enabled = $3, updated_by = $4, updated_at = now()",
                )
                .bind(org.org_id)
                .bind(key.as_str())
                .bind(enabled)
                .bind(org.user)
                .execute(&mut *c)
                .await?;
                audit::append(
                    c,
                    org.org_id,
                    &audit::policy_changed(org.actor(), org.org_id, key.code(), enabled),
                )
                .await?;
                // Switched on: agent grants into production that their giver could not give now end.
                if enabled && key == PolicyKey::ProtectProduction {
                    crate::policy::revoke_unmanaged_production_grants(c, source, org.org_id, None)
                        .await?;
                }
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    tracing::info!(policy = key.as_str(), enabled, "policy changed");
    Ok(Json(Policy {
        policy: key,
        enabled,
        default_enabled: true,
    }))
}

/// Production access on one project, for one member or one group.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProductionAccess {
    pub id: Uuid,
    pub project_id: Uuid,
    /// The member it was given to, by user public id (unset for a group, or once the user left the workspace).
    pub user_id: Option<String>,
    /// The group it was given to (Team; unset for a member).
    pub group_id: Option<Uuid>,
    /// When it ends by itself; unset until removed.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    pub reason: String,
    /// Public id of the user who gave it.
    pub created_by: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProductionAccessList {
    pub items: Vec<ProductionAccess>,
    /// Whether the caller may give and remove production access on this project.
    pub can_manage: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewProductionAccess {
    /// The member to give production access to (a member of the workspace), by user public id.
    pub user_id: String,
    /// Optional end (RFC 3339, in the future). Omit to keep it until removed.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    /// Why, for the record (at most 256 characters).
    #[serde(default)]
    pub reason: String,
}

const ACCESS_COLS: &str = "id, project_id, user_id, group_id, expires_at, reason, created_by, created_at, \
     (SELECT u.public_id FROM users u WHERE u.id = user_id) AS user_public_id, \
     (SELECT u.public_id FROM users u WHERE u.id = created_by) AS created_by_public_id";

fn access_from_row(r: &sql::PgRow) -> sql::Result<ProductionAccess> {
    let expires: Option<OffsetDateTime> = r.try_get("expires_at")?;
    Ok(ProductionAccess {
        id: r.try_get("id")?,
        project_id: r.try_get("project_id")?,
        user_id: r.try_get("user_public_id")?,
        group_id: r.try_get("group_id")?,
        expires_at: expires.map(|t| t.to_offset(time::UtcOffset::UTC)),
        reason: r.try_get("reason")?,
        created_by: r.try_get("created_by_public_id")?,
        created_at: utc(r, "created_at")?,
    })
}

#[utoipa::path(
    get,
    path = "/v1/projects/{project_id}/production-access",
    operation_id = "list_production_access",
    tag = "policies",
    summary = "Who has production access on a project beyond its managers",
    params(("project_id" = Uuid, Path, description = "Project id")),
    responses(
        (status = 200, description = "OK", body = ProductionAccessList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_access(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(project_id): ApiPath<Uuid>,
) -> Result<Json<ProductionAccessList>, ApiError> {
    let access = state.access(org);
    let list = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let scope = access.scope(c).await?;
                scope.require(project_id, ProjectRole::Viewer)?;
                let can_manage = policy::manages_production(&access.caller(), &scope, project_id);
                let rows = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
                    "SELECT {ACCESS_COLS} FROM production_access WHERE project_id = $1 ORDER BY created_at"
                )))
                .bind(project_id)
                .fetch_all(c)
                .await?;
                Ok::<_, ApiError>(ProductionAccessList {
                    items: all(&rows, access_from_row)?,
                    can_manage,
                })
            })
        })
        .await?;
    Ok(Json(list))
}

#[utoipa::path(
    post,
    path = "/v1/projects/{project_id}/production-access",
    operation_id = "give_production_access",
    tag = "policies",
    summary = "Give a member production access on a project (workspace owners and admins, project admins)",
    description = "The member, and every agent they connected, may then use and write the project's production secrets. Giving it again replaces the expiry and reason.",
    params(("project_id" = Uuid, Path, description = "Project id")),
    request_body = NewProductionAccess,
    responses(
        (status = 201, description = "Given", body = ProductionAccess, headers(("Location" = String, description = "URL of the new resource"))),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn give(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(project_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<NewProductionAccess>,
) -> Result<Response, ApiError> {
    if input
        .expires_at
        .is_some_and(|t| t <= OffsetDateTime::now_utc())
    {
        return Err(ApiError::validation("`expires_at` must be in the future"));
    }
    if input.reason.chars().count() > 256 {
        return Err(ApiError::validation(
            "`reason` must be at most 256 characters",
        ));
    }
    let access = state.access(org);
    let given = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let scope = access.scope(c).await?;
                scope.require(project_id, ProjectRole::Viewer)?;
                if !policy::manages_production(&access.caller(), &scope, project_id) {
                    return Err(policy::production_managers_only());
                }
                let user_id = PublicKind::User
                    .resolve_input(c, &input.user_id, "`user_id` must be a member of the workspace")
                    .await?;
                let member: Option<i32> =
                    sql::query_scalar("SELECT 1 FROM memberships WHERE user_id = $1")
                        .bind(user_id)
                        .fetch_optional(&mut *c)
                        .await?;
                if member.is_none() {
                    return Err(ApiError::validation(
                        "`user_id` must be a member of the workspace",
                    ));
                }
                let row = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
                    "INSERT INTO production_access \
                     (org_id, project_id, user_id, expires_at, reason, created_by) \
                     VALUES ($1, $2, $3, $4, $5, $6) \
                     ON CONFLICT (org_id, project_id, user_id) WHERE user_id IS NOT NULL \
                     DO UPDATE SET expires_at = $4, reason = $5, created_by = $6, created_at = now() \
                     RETURNING {ACCESS_COLS}"
                )))
                .bind(org.org_id)
                .bind(project_id)
                .bind(user_id)
                .bind(input.expires_at)
                .bind(input.reason)
                .bind(org.user)
                .fetch_one(&mut *c)
                .await?;
                let given = access_from_row(&row)?;
                let event = audit::production_access_given(
                    org.actor(),
                    org.org_id,
                    project_id,
                    Some(user_id),
                    None,
                    given.expires_at,
                );
                audit::append(c, org.org_id, &event).await?;
                Ok::<_, ApiError>(given)
            })
        })
        .await?;
    tracing::info!(project.id = %project_id, "production access given");
    Ok(created(
        format!("/v1/projects/{project_id}/production-access/{}", given.id),
        given,
    ))
}

#[utoipa::path(
    delete,
    path = "/v1/projects/{project_id}/production-access/{access_id}",
    operation_id = "remove_production_access",
    tag = "policies",
    summary = "Remove production access (workspace owners and admins, project admins)",
    description = "Agents of the person lose production secrets within the gateway's 10-second grant cache.",
    params(
        ("project_id" = Uuid, Path, description = "Project id"),
        ("access_id" = Uuid, Path, description = "Production access id"),
    ),
    responses(
        (status = 204, description = "Removed"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn remove(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((project_id, access_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let access = state.access(org);
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let scope = access.scope(c).await?;
                scope.require(project_id, ProjectRole::Viewer)?;
                if !policy::manages_production(&access.caller(), &scope, project_id) {
                    return Err(policy::production_managers_only());
                }
                let row: Option<(Option<Uuid>, Option<Uuid>)> = sql::query_as(
                    "DELETE FROM production_access WHERE id = $1 AND project_id = $2 \
                     RETURNING user_id, group_id",
                )
                .bind(access_id)
                .bind(project_id)
                .fetch_optional(&mut *c)
                .await?;
                let Some((user_id, group_id)) = row else {
                    return deleted_or_404(0);
                };
                let event = audit::production_access_removed(
                    org.actor(),
                    org.org_id,
                    project_id,
                    user_id,
                    group_id,
                );
                audit::append(c, org.org_id, &event).await?;
                Ok(StatusCode::NO_CONTENT)
            })
        })
        .await
}
