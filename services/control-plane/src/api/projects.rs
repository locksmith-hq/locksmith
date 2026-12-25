//! Projects: create, get, list, patch, delete, and the caller's own project roles.
//!
//! Each route asks the project access seam first ([`crate::project_access`]): reading needs
//! `viewer`, changing the project needs `admin`. A rename is an audit event (`project.renamed`).

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::agents::limits_json;
use super::default_environments;
use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{CreateErrors, DeleteErrors, ListErrors, ReadErrors, WriteErrors};
use super::{
    Page, PageParams, Paged, Patch, all, common_cols, created, deleted_or_404, one, utc,
    validate_description, validate_rename, validate_slug_name,
};
use crate::app::AppState;
use crate::audit;
use crate::auth::OrgBinding;
use crate::db::sql::{self, Row};
use crate::plans::{self, Counted};
use crate::problem::ApiError;
use crate::project_access::ProjectRole;
use ls_agent_token::limits::Limits;

/// A project's columns: the shared ones and its picture.
macro_rules! project_cols {
    () => {
        concat!(common_cols!(), ", avatar")
    };
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Project {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    /// The project's picture as an image data URL (PNG, JPEG or WebP); null when it has none
    /// (a console shows its initials).
    #[schema(required = true)]
    pub avatar: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewProject {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// `false` makes the project without the workspace's default environments, for a client that creates its own.
    /// The default is `true`.
    #[serde(default = "yes")]
    pub with_default_environments: bool,
}

pub(super) fn yes() -> bool {
    true
}

pub(super) fn from_row(r: &sql::PgRow) -> sql::Result<Project> {
    Ok(Project {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        description: r.try_get("description")?,
        avatar: r.try_get("avatar")?,
        created_at: utc(r, "created_at")?,
        updated_at: utc(r, "updated_at")?,
    })
}

#[utoipa::path(
    post,
    path = "/v1/projects",
    operation_id = "create_project",
    tag = "projects",
    summary = "Create a project",
    request_body = NewProject,
    responses(
        (status = 201, description = "Created", body = Project, headers(("Location" = String, description = "URL of the new resource"))),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewProject>,
) -> Result<Response, ApiError> {
    validate_slug_name(&input.name)?;
    validate_description(&input.description)?;
    let access = state.access(org);
    let project = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                plans::room(c, org.org_id, Counted::Projects).await?;
                let row = sql::query(concat!(
                    "INSERT INTO projects (org_id, name, description) VALUES ($1, $2, $3) RETURNING ",
                    project_cols!()
                ))
                .bind(org.org_id)
                .bind(input.name)
                .bind(input.description)
                .fetch_one(&mut *c)
                .await?;
                let project = from_row(&row)?;
                // Every project starts with the workspace's environments, unless the caller said not to, in the same
                // transaction, so it can hold a secret at once. One insert each, in list order:
                // uuidv7 ids keep that order, which is the order the console shows them in.
                // Only as many as the plan allows in one project: the first ones of the list.
                let most = plans::read(c, org.org_id)
                    .await?
                    .limits
                    .environments_per_project
                    .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
                let event = audit::project_created(org.actor(), org.org_id, project.id);
                audit::append(c, org.org_id, &event).await?;
                let defaults = if input.with_default_environments {
                    default_environments::current(c).await?
                } else {
                    Vec::new()
                };
                // Users' agents ask before they change anything in production (AP-1). Agent identities don't: nobody
                // may be there to answer.
                let asks_first = limits_json(Some(&Limits::ask_before_changes()))?;
                for env in defaults.into_iter().take(most) {
                    let environment_id: Uuid = sql::query_scalar(
                        "INSERT INTO environments (org_id, project_id, name, production, agent_limits, \
                           agent_limits_identities) \
                         VALUES ($1, $2, $3, $4, CASE WHEN $4 THEN $5::text::jsonb END, NOT $4) RETURNING id",
                    )
                    .bind(org.org_id)
                    .bind(project.id)
                    .bind(env.name)
                    .bind(env.production)
                    .bind(&asks_first)
                    .fetch_one(&mut *c)
                    .await?;
                    let event = audit::environment_event(
                        ls_audit::kind::ENVIRONMENT_CREATED,
                        org.actor(),
                        org.org_id,
                        project.id,
                        environment_id,
                        Some(env.production),
                    );
                    audit::append(c, org.org_id, &event).await?;
                }
                access.created(c, project.id).await?;
                Ok::<_, ApiError>(project)
            })
        })
        .await?;
    Ok(created(format!("/v1/projects/{}", project.id), project))
}

#[utoipa::path(
    get,
    path = "/v1/projects/{project_id}",
    operation_id = "get_project",
    tag = "projects",
    summary = "Get a project",
    params(("project_id" = Uuid, Path, description = "Project id")),
    responses(
        (status = 200, description = "OK", body = Project),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_one(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(project_id): ApiPath<Uuid>,
) -> Result<Json<Project>, ApiError> {
    let access = state.access(org);
    let row = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                // A role on the project, or a grant in it (PK-2).
                access.require_open(c, project_id).await?;
                let row = sql::query(concat!(
                    "SELECT ",
                    project_cols!(),
                    " FROM projects WHERE id = $1"
                ))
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
    path = "/v1/projects",
    operation_id = "list_projects",
    tag = "projects",
    summary = "List projects",
    params(PageParams),
    responses(
        (status = 200, description = "A page of projects", body = Paged<Project>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(params): ApiQuery<PageParams>,
) -> Result<Json<Paged<Project>>, ApiError> {
    let page: Page = params.resolve()?;
    let access = state.access(org);
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                // `None` is every project of the workspace; an empty list is none of them.
                // Projects reached through a grant are listed too (PK-2).
                let visible = access.reach(c).await?.visible();
                let rows = sql::query(concat!(
                    "SELECT ",
                    project_cols!(),
                    " FROM projects WHERE ($1::uuid IS NULL OR id > $1) \
                     AND ($3::uuid[] IS NULL OR id = ANY($3)) ORDER BY id LIMIT $2"
                ))
                .bind(page.after)
                .bind(page.fetch())
                .bind(visible)
                .fetch_all(c)
                .await?;
                all(&rows, from_row)
            })
        })
        .await?;
    Ok(Json(Paged::new(rows, page, |p| p.id)))
}

#[utoipa::path(
    patch,
    path = "/v1/projects/{project_id}",
    operation_id = "update_project",
    tag = "projects",
    summary = "Update a project",
    params(("project_id" = Uuid, Path, description = "Project id")),
    request_body = Patch,
    responses(
        (status = 200, description = "OK", body = Project),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn patch(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(project_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<Patch>,
) -> Result<Json<Project>, ApiError> {
    input.validate()?;
    // A name is kept without the spaces around it, the way the console shows it.
    let name = input.name.map(|n| n.trim().to_owned());
    let access = state.access(org);
    let row = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                access.require(c, project_id, ProjectRole::Admin).await?;
                let before: Option<String> =
                    sql::query_scalar("SELECT name FROM projects WHERE id = $1 FOR UPDATE")
                        .bind(project_id)
                        .fetch_optional(&mut *c)
                        .await?;
                if let Some(old) = &before {
                    validate_rename(old, name.as_deref(), validate_slug_name)?;
                }
                let renamed = matches!((&before, &name), (Some(old), Some(new)) if old != new);
                let row = sql::query(concat!(
                    "UPDATE projects SET name = COALESCE($2, name), \
                     description = COALESCE($3, description), updated_at = now() \
                     WHERE id = $1 RETURNING ",
                    project_cols!()
                ))
                .bind(project_id)
                .bind(name)
                .bind(input.description)
                .fetch_optional(&mut *c)
                .await?;
                let project = one(row, from_row)?;
                if renamed {
                    let event = audit::project_renamed(org.actor(), org.org_id, project_id);
                    audit::append(c, org.org_id, &event).await?;
                }
                Ok::<_, ApiError>(project)
            })
        })
        .await?;
    Ok(Json(row))
}

/// Body of `PUT /v1/projects/{project_id}/avatar`: an image data URL, or null to remove the
/// picture. The field must be present.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewProjectAvatar {
    /// A PNG, JPEG or WebP image as a base64 data URL, at most 64 KB of image; null removes it.
    #[serde(deserialize_with = "present")]
    #[schema(required = true)]
    pub avatar: Option<String>,
}

/// A nullable field that must still be sent: without a `default`, serde refuses its absence.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d)
}

/// `PUT /v1/projects/{project_id}/avatar`: a project admin sets or removes the project's
/// picture. How a project looks is not who may do what, so, like a workspace's icon, it is not an
/// audit event.
#[utoipa::path(
    put,
    path = "/v1/projects/{project_id}/avatar",
    operation_id = "set_project_avatar",
    tag = "projects",
    summary = "Set or remove a project's picture",
    params(("project_id" = Uuid, Path, description = "Project id")),
    request_body = NewProjectAvatar,
    responses(
        (status = 200, description = "OK", body = Project),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn set_avatar(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(project_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<NewProjectAvatar>,
) -> Result<Json<Project>, ApiError> {
    if input
        .avatar
        .as_deref()
        .is_some_and(|a| !super::me::is_avatar(a))
    {
        return Err(ApiError::validation(
            "`avatar` must be a base64 PNG, JPEG or WebP data URL of at most 64 KB",
        ));
    }
    let access = state.access(org);
    let row = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                access.require(c, project_id, ProjectRole::Admin).await?;
                let row = sql::query(concat!(
                    "UPDATE projects SET avatar = $2, updated_at = now() WHERE id = $1 RETURNING ",
                    project_cols!()
                ))
                .bind(project_id)
                .bind(input.avatar)
                .fetch_optional(c)
                .await?;
                one(row, from_row)
            })
        })
        .await?;
    Ok(Json(row))
}

/// Whether deleting a project or an environment may take the secrets in it along.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DeleteContents {
    /// `true` deletes the secrets in it too, with their versions and every access to them. Without it, one that still
    /// holds a secret is a `409` and nothing changes.
    #[serde(default)]
    pub delete_secrets: bool,
}

/// `409` while the project has an encryption key that is not past its own waiting period. A deleted key makes what it
/// encrypted unreadable for good, so a project's deletion is never a way around that wait.
async fn refuse_with_live_keys(
    c: &mut sql::PgConnection,
    project_id: Uuid,
) -> Result<(), ApiError> {
    let live: bool = sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM kms_keys WHERE project_id = $1 \
         AND (state <> 'pending_deletion' OR deletion_at > now()))",
    )
    .bind(project_id)
    .fetch_one(c)
    .await?;
    if live {
        return Err(ApiError::conflict(
            "the project still has encryption keys, and what they encrypted is unreadable without them; \
             schedule their deletion first, then delete the project once their waiting period has passed",
        ));
    }
    Ok(())
}

/// The project's environments go with it, and its secrets when the caller asks for that. The transaction keeps
/// everything as it was when any part is refused.
#[utoipa::path(
    delete,
    path = "/v1/projects/{project_id}",
    operation_id = "delete_project",
    tag = "projects",
    summary = "Delete a project",
    params(("project_id" = Uuid, Path, description = "Project id"), DeleteContents),
    responses(
        (status = 204, description = "Deleted"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn delete(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(project_id): ApiPath<Uuid>,
    ApiQuery(query): ApiQuery<DeleteContents>,
) -> Result<StatusCode, ApiError> {
    let access = state.access(org);
    let status = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                access.require(c, project_id, ProjectRole::Admin).await?;
                // Locked, so no secret or key is added to it while it goes.
                sql::query("SELECT 1 FROM projects WHERE id = $1 FOR UPDATE")
                    .bind(project_id)
                    .execute(&mut *c)
                    .await?;
                // Deleting the project deletes its environments: a production or restricted one needs someone who
                // manages production, as deleting it alone does.
                let protected: bool = sql::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM environments WHERE project_id = $1 \
                     AND (production OR restricted))",
                )
                .bind(project_id)
                .fetch_one(&mut *c)
                .await?;
                if protected {
                    super::environments::manages_production(&access, c, project_id).await?;
                }
                crate::secret_changes::refuse_in_bulk(
                    c,
                    project_id,
                    None,
                    "Changes to secrets in one of its environments need approval. Turn that off before deleting it.",
                )
                .await?;
                refuse_with_live_keys(c, project_id).await?;
                super::secrets::remove_all(c, &access, org, project_id, None, query.delete_secrets)
                    .await?;
                sql::query("DELETE FROM environments WHERE project_id = $1")
                    .bind(project_id)
                    .execute(&mut *c)
                    .await?;
                let n = sql::query("DELETE FROM projects WHERE id = $1")
                    .bind(project_id)
                    .execute(&mut *c)
                    .await?
                    .rows_affected();
                let status = deleted_or_404(n)?;
                let event = audit::project_deleted(org.actor(), org.org_id, project_id);
                audit::append(c, org.org_id, &event).await?;
                Ok::<_, ApiError>(status)
            })
        })
        .await?;
    Ok(status)
}

/// One role on one project.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProjectRoleOn {
    pub project_id: Uuid,
    pub role: ProjectRole,
}

/// The caller's own reach: `everywhere` is the role they hold on every project of the workspace
/// (null when they hold none), `projects` their roles on single projects. The higher of the two
/// counts. The open build answers `admin` everywhere for every member.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProjectRoles {
    #[schema(required = true)]
    pub everywhere: Option<ProjectRole>,
    pub projects: Vec<ProjectRoleOn>,
}

/// So the console shows only what the caller may do.
#[utoipa::path(
    get,
    path = "/v1/orgs/current/project-roles",
    operation_id = "get_project_roles",
    tag = "projects",
    summary = "The caller's project roles",
    responses(
        (status = 200, description = "OK", body = ProjectRoles),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn roles(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<ProjectRoles>, ApiError> {
    let access = state.access(org);
    let scope = state
        .db()
        .with_org(org, move |c| Box::pin(async move { access.scope(c).await }))
        .await?;
    Ok(Json(ProjectRoles {
        everywhere: scope.everywhere,
        projects: scope
            .projects
            .into_iter()
            .map(|(project_id, role)| ProjectRoleOn { project_id, role })
            .collect(),
    }))
}
