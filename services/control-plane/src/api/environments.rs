//! Environments under a project: create, get, list, patch, delete.
//!
//! Reading needs the project role `viewer`, changing an environment needs `admin`. Setting or removing the production
//! tag, and deleting a production environment, need the right to manage production on the project (a workspace
//! owner or admin, or the project's own admin: [`policy::manages_production`]), because the tag is what protects
//! production secrets. Every change is in the workspace's Activity (`environment.*`).

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::agent_approvals;
use super::agents::{limits_from_row, limits_json};
use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{DeleteErrors, ListErrors, ReadErrors, WriteErrors};
use super::{
    CursorParams, Page, PageParams, Paged, all, common_cols, created, deleted_or_404,
    exists_or_404, one, utc, validate_description, validate_name, validate_rename,
    validate_slug_name,
};
use crate::app::AppState;
use crate::audit;
use crate::auth::OrgBinding;
use crate::db::sql::{self, Row};
use crate::plans::{self, Counted};
use crate::policy;
use crate::problem::{ApiError, Kind};
use crate::project_access::{Access, ProjectRole};
use crate::secret_changes;
use ls_agent_token::limits::Limits;
use ls_audit::kind;

/// What agents may do without asking with an environment's secrets.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentAgentLimits {
    /// A version 2 document, checked beside the limits on the agent and its grants: the strictest wins. `null`: none.
    /// Never left out, so that a change to the other field can't take them off unseen.
    #[serde(deserialize_with = "Option::deserialize")]
    #[schema(value_type = Option<Limits>, required = true)]
    pub limits: Option<Limits>,
    /// They hold for agent identities too, not only for users' agents.
    pub agent_identities: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Environment {
    pub id: Uuid,
    pub project_id: Uuid,
    pub name: String,
    pub description: String,
    /// Tagged production: guarded in the console. Not tied to the environment's name or place.
    pub production: bool,
    /// Restricted: only the workspace's owners and admins, the project's admins and those
    /// granted it reach its secrets (PK-3).
    pub restricted: bool,
    /// Changes to its secrets wait for approval.
    pub require_approval: bool,
    pub agent_limits: EnvironmentAgentLimits,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewEnvironment {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub production: bool,
}

/// `PATCH` body of an environment: name, description and the production tag.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentPatch {
    pub name: Option<String>,
    pub description: Option<String>,
    pub production: Option<bool>,
    /// `false` stops asking for approval of changes to its secrets (workspace owners and admins). Asking for it is not
    /// part of this build: `true` is refused unless it is on already.
    pub require_approval: Option<bool>,
    /// What agents may do without asking, now and those connected later. In a production environment only whoever
    /// manages production sets it. A user can approve past it for their own agent only as an owner or admin.
    pub agent_limits: Option<EnvironmentAgentLimits>,
}

impl EnvironmentPatch {
    fn validate(&self) -> Result<(), ApiError> {
        if self.name.is_none()
            && self.description.is_none()
            && self.production.is_none()
            && self.require_approval.is_none()
            && self.agent_limits.is_none()
        {
            return Err(ApiError::validation(
                "provide `name` and/or `description` to change",
            ));
        }
        if let Some(n) = &self.name {
            validate_name(n)?;
        }
        if let Some(d) = &self.description {
            validate_description(d)?;
        }
        if let Some(l) = self.agent_limits.as_ref().and_then(|a| a.limits.as_ref())
            && l.v < 2
        {
            return Err(ApiError::validation("`agent_limits.limits.v` must be 2"));
        }
        Ok(())
    }
}

fn from_row(r: &sql::PgRow) -> sql::Result<Environment> {
    Ok(Environment {
        id: r.try_get("id")?,
        project_id: r.try_get("project_id")?,
        name: r.try_get("name")?,
        description: r.try_get("description")?,
        production: r.try_get("production")?,
        restricted: r.try_get("restricted")?,
        require_approval: r.try_get("require_approval")?,
        agent_limits: EnvironmentAgentLimits {
            limits: limits_from_row(r)?,
            agent_identities: r.try_get("agent_limits_identities")?,
        },
        created_at: utc(r, "created_at")?,
        updated_at: utc(r, "updated_at")?,
    })
}

#[utoipa::path(
    post,
    path = "/v1/projects/{project_id}/environments",
    operation_id = "create_environment",
    tag = "environments",
    summary = "Create an environment",
    params(("project_id" = Uuid, Path, description = "Project id")),
    request_body = NewEnvironment,
    responses(
        (status = 201, description = "Created", body = Environment, headers(("Location" = String, description = "URL of the new resource"))),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(project_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<NewEnvironment>,
) -> Result<Response, ApiError> {
    validate_slug_name(&input.name)?;
    validate_description(&input.description)?;
    let access = state.access(org);
    let env = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                access.require(c, project_id, ProjectRole::Admin).await?;
                exists_or_404(
                    c,
                    sql::query_scalar("SELECT 1 FROM projects WHERE id = $1").bind(project_id),
                )
                .await?;
                plans::room(c, org.org_id, Counted::EnvironmentsIn(project_id)).await?;
                let row = sql::query(concat!(
                    "INSERT INTO environments (org_id, project_id, name, description, production) \
                     VALUES ($1, $2, $3, $4, $5) RETURNING project_id, production, restricted, require_approval, agent_limits::text AS limits, agent_limits_identities, ",
                    common_cols!()
                ))
                .bind(org.org_id)
                .bind(project_id)
                .bind(input.name)
                .bind(input.description)
                .bind(input.production)
                .fetch_one(&mut *c)
                .await?;
                let env = from_row(&row)?;
                let event = audit::environment_event(
                    kind::ENVIRONMENT_CREATED,
                    org.actor(),
                    org.org_id,
                    project_id,
                    env.id,
                    Some(env.production),
                );
                audit::append(c, org.org_id, &event).await?;
                Ok::<_, ApiError>(env)
            })
        })
        .await?;
    Ok(created(
        format!("/v1/projects/{project_id}/environments/{}", env.id),
        env,
    ))
}

#[utoipa::path(
    get,
    path = "/v1/projects/{project_id}/environments/{environment_id}",
    operation_id = "get_environment",
    tag = "environments",
    summary = "Get an environment",
    params(("project_id" = Uuid, Path, description = "Project id"), ("environment_id" = Uuid, Path, description = "Environment id")),
    responses(
        (status = 200, description = "OK", body = Environment),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_one(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((project_id, environment_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Json<Environment>, ApiError> {
    let access = state.access(org);
    let row = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let reach = access.require_open(c, project_id).await?;
                // Through grants only, just the granted environments exist (PK-2).
                if reach.granted_only(project_id)
                    && reach.granted_in(project_id, environment_id).is_none()
                {
                    return Err(ApiError::not_found());
                }
                let row = sql::query(concat!(
                    "SELECT project_id, production, restricted, require_approval, agent_limits::text AS limits, agent_limits_identities, ",
                    common_cols!(),
                    " FROM environments WHERE id = $1 AND project_id = $2"
                ))
                .bind(environment_id)
                .bind(project_id)
                .fetch_optional(c)
                .await?;
                one(row, from_row)
            })
        })
        .await?;
    Ok(Json(row))
}

#[utoipa::path(
    get,
    path = "/v1/projects/{project_id}/environments",
    operation_id = "list_environments",
    tag = "environments",
    summary = "List environments",
    params(("project_id" = Uuid, Path, description = "Project id"), PageParams),
    responses(
        (status = 200, description = "A page of environments", body = Paged<Environment>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(project_id): ApiPath<Uuid>,
    ApiQuery(params): ApiQuery<PageParams>,
) -> Result<Json<Paged<Environment>>, ApiError> {
    let page: Page = params.resolve()?;
    let access = state.access(org);
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let reach = access.require_open(c, project_id).await?;
                // Through grants only, just the granted environments are listed (PK-2).
                let only: Option<Vec<Uuid>> = reach
                    .granted_only(project_id)
                    .then(|| reach.granted_targets(project_id).0);
                exists_or_404(
                    c,
                    sql::query_scalar("SELECT 1 FROM projects WHERE id = $1").bind(project_id),
                )
                .await?;
                let rows = sql::query(concat!(
                    "SELECT project_id, production, restricted, require_approval, agent_limits::text AS limits, agent_limits_identities, ",
                    common_cols!(),
                    " FROM environments WHERE project_id = $1 AND ($2::uuid IS NULL OR id > $2) \
                     AND ($4::uuid[] IS NULL OR id = ANY($4)) ORDER BY id LIMIT $3"
                ))
                .bind(project_id)
                .bind(page.after)
                .bind(page.fetch())
                .bind(only)
                .fetch_all(c)
                .await?;
                all(&rows, from_row)
            })
        })
        .await?;
    Ok(Json(Paged::new(rows, page, |e| e.id)))
}

#[utoipa::path(
    get,
    path = "/v1/environments",
    operation_id = "list_all_environments",
    tag = "environments",
    summary = "List the environments of every project the caller may open",
    params(CursorParams),
    responses(
        (status = 200, description = "A page of up to 1000 environments", body = Paged<Environment>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_all(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(params): ApiQuery<CursorParams>,
) -> Result<Json<Paged<Environment>>, ApiError> {
    let page = params.page()?;
    let access = state.access(org);
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let may = access.reach(c).await?.readable();
                let rows = sql::query(concat!(
                    "SELECT project_id, production, restricted, require_approval, agent_limits::text AS limits, agent_limits_identities, ",
                    common_cols!(),
                    " FROM environments WHERE ($1::uuid IS NULL OR id > $1) \
                     AND ($3 OR project_id = ANY($4) OR id = ANY($5)) ORDER BY id LIMIT $2"
                ))
                .bind(page.after)
                .bind(page.fetch())
                .bind(may.is_none());
                let may = may.unwrap_or_default();
                let rows = rows.bind(may.projects).bind(may.open).fetch_all(c).await?;
                all(&rows, from_row)
            })
        })
        .await?;
    Ok(Json(Paged::new(rows, page, |e| e.id)))
}

#[utoipa::path(
    patch,
    path = "/v1/projects/{project_id}/environments/{environment_id}",
    operation_id = "update_environment",
    tag = "environments",
    summary = "Update an environment",
    params(("project_id" = Uuid, Path, description = "Project id"), ("environment_id" = Uuid, Path, description = "Environment id")),
    request_body = EnvironmentPatch,
    responses(
        (status = 200, description = "OK", body = Environment),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn patch(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((project_id, environment_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(input): ApiJson<EnvironmentPatch>,
) -> Result<Json<Environment>, ApiError> {
    input.validate()?;
    let sets_limits = input.agent_limits.is_some();
    let limits = limits_json(input.agent_limits.as_ref().and_then(|a| a.limits.as_ref()))?;
    let identities = input.agent_limits.map(|a| a.agent_identities);
    let access = state.access(org);
    let source = state.project_access();
    let row = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                access.require(c, project_id, ProjectRole::Admin).await?;
                let before = sql::query(
                    "SELECT production, name, require_approval FROM environments WHERE id = $1 AND project_id = $2 FOR UPDATE",
                )
                .bind(environment_id)
                .bind(project_id)
                .fetch_optional(&mut *c)
                .await?;
                let before = before.ok_or_else(ApiError::not_found)?;
                let old: String = before.try_get("name")?;
                let approval: bool = before.try_get("require_approval")?;
                let before: bool = before.try_get("production")?;
                validate_rename(&old, input.name.as_deref(), validate_slug_name)?;
                let only_limits = sets_limits
                    && input.name.is_none()
                    && input.description.is_none()
                    && input.production.is_none();
                let tag = input.production.filter(|p| *p != before);
                // The tag, and a production environment's name (which agents, `smith` and deployments use) and agent
                // limits, need the right to manage production.
                if tag.is_some() || (before && (input.name.is_some() || sets_limits)) {
                    manages_production(&access, c, project_id).await?;
                }
                match input.require_approval {
                    Some(false) if approval => {
                        secret_changes::turn_off(c, &org, project_id, environment_id).await?;
                    }
                    Some(true) if !approval => {
                        return Err(ApiError::new(
                            Kind::PlanFeature,
                            "Approval of secret changes is not included in this plan.",
                        ));
                    }
                    _ => {}
                }
                let row = sql::query(concat!(
                    "UPDATE environments SET name = COALESCE($3, name), \
                     description = COALESCE($4, description), production = COALESCE($5, production), \
                     agent_limits = CASE WHEN $6 THEN $7::text::jsonb ELSE agent_limits END, \
                     agent_limits_identities = COALESCE($8, agent_limits_identities), \
                     updated_at = now() WHERE id = $1 AND project_id = $2 RETURNING project_id, production, restricted, require_approval, agent_limits::text AS limits, agent_limits_identities, ",
                    common_cols!()
                ))
                .bind(environment_id)
                .bind(project_id)
                .bind(input.name)
                .bind(input.description)
                .bind(input.production)
                .bind(sets_limits)
                .bind(limits)
                .bind(identities)
                .fetch_optional(&mut *c)
                .await?;
                let env = one(row, from_row)?;
                // Newly production: agent grants into it from someone who does not manage the project end now.
                if tag == Some(true) {
                    crate::policy::revoke_unmanaged_production_grants(
                        c,
                        source,
                        org.org_id,
                        Some(environment_id),
                    )
                    .await?;
                    // ...and first-use pins of its secrets end: a production key goes only where
                    // an owner or admin bound it.
                    super::gateway_bindings::drop_production_first_use_pins(
                        c,
                        org.actor(),
                        org.org_id,
                        Some(environment_id),
                    )
                    .await?;
                }
                if sets_limits {
                    if env.agent_limits.limits.is_some() {
                        agent_approvals::end_environment_passes(c, environment_id).await?;
                    }
                    let event = audit::environment_agent_limits_set(
                        org.actor(),
                        org.org_id,
                        project_id,
                        environment_id,
                        env.agent_limits.limits.as_ref(),
                    );
                    audit::append(c, org.org_id, &event).await?;
                    if only_limits {
                        return Ok(env);
                    }
                }
                let event = audit::environment_event(
                    kind::ENVIRONMENT_CHANGED,
                    org.actor(),
                    org.org_id,
                    project_id,
                    environment_id,
                    tag,
                );
                audit::append(c, org.org_id, &event).await?;
                Ok::<_, ApiError>(env)
            })
        })
        .await?;
    Ok(Json(row))
}

/// `409` while the environment still has secrets, unless the caller asks for them to go too.
#[utoipa::path(
    delete,
    path = "/v1/projects/{project_id}/environments/{environment_id}",
    operation_id = "delete_environment",
    tag = "environments",
    summary = "Delete an environment",
    params(("project_id" = Uuid, Path, description = "Project id"), ("environment_id" = Uuid, Path, description = "Environment id"), super::projects::DeleteContents),
    responses(
        (status = 204, description = "Deleted"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn delete(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((project_id, environment_id)): ApiPath<(Uuid, Uuid)>,
    ApiQuery(query): ApiQuery<super::projects::DeleteContents>,
) -> Result<StatusCode, ApiError> {
    let access = state.access(org);
    let status = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                access.require(c, project_id, ProjectRole::Admin).await?;
                // A production or restricted environment is deleted only by someone who manages production.
                let protected: Option<bool> = sql::query_scalar(
                    "SELECT production OR restricted FROM environments WHERE id = $1 AND project_id = $2 FOR UPDATE",
                )
                .bind(environment_id)
                .bind(project_id)
                .fetch_optional(&mut *c)
                .await?;
                if protected == Some(true) {
                    manages_production(&access, c, project_id).await?;
                }
                secret_changes::refuse_in_bulk(
                    c,
                    project_id,
                    Some(environment_id),
                    "Changes to this environment's secrets need approval. Turn that off before deleting it.",
                )
                .await?;
                super::secrets::remove_all(
                    c,
                    &access,
                    org,
                    project_id,
                    Some(environment_id),
                    query.delete_secrets,
                )
                .await?;
                // A connection's typed-in token opens only with this environment's seal key: the tokens no connection
                // names go with it, and a token a connection still names keeps it.
                super::integrations::drop_unused_tokens(c, Some(project_id), Some(environment_id), 0.0).await?;
                let in_use: bool = sql::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM integration_credentials WHERE environment_id = $1)",
                )
                .bind(environment_id)
                .fetch_one(&mut *c)
                .await?;
                if in_use {
                    return Err(ApiError::conflict(
                        "a connection's token is encrypted with this environment's key; \
                         give the connection a new token or remove it first",
                    ));
                }
                let n = sql::query("DELETE FROM environments WHERE id = $1 AND project_id = $2")
                    .bind(environment_id)
                    .bind(project_id)
                    .execute(&mut *c)
                    .await?
                    .rows_affected();
                let status = deleted_or_404(n)?;
                let event = audit::environment_event(
                    kind::ENVIRONMENT_DELETED,
                    org.actor(),
                    org.org_id,
                    project_id,
                    environment_id,
                    None,
                );
                audit::append(c, org.org_id, &event).await?;
                Ok::<_, ApiError>(status)
            })
        })
        .await?;
    Ok(status)
}

/// `403` unless the caller manages production on the project ([`policy::manages_production`]).
pub(crate) async fn manages_production(
    access: &Access,
    c: &mut sql::PgConnection,
    project_id: Uuid,
) -> Result<(), ApiError> {
    let scope = access.scope(c).await?;
    if policy::manages_production(&access.caller(), &scope, project_id) {
        Ok(())
    } else {
        Err(policy::production_tag_managers_only())
    }
}
