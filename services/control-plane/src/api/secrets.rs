//! Secret metadata under a project and environment. There is no value field here: input types
//! reject unknown fields, so a `value` is a `400` and nothing is stored. Values are written as
//! versions (`versions.rs`); `version_count` counts them.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{DeleteErrors, ListErrors, ReadErrors, WriteErrors};
use super::{
    CursorParams, Page, PageParams, Paged, Patch, all, common_cols, created, deleted_or_404,
    exists_or_404, one, utc, validate_description, validate_rename, validate_variable_name,
};
use crate::app::AppState;
use crate::audit;
use crate::auth::OrgBinding;
use crate::authz::Permission;
use crate::db::sql::{self, Row};
use crate::live;
use crate::policy;
use crate::problem::ApiError;
use crate::project_access::{Access, ProjectRole};
use crate::secret_changes::{self, Ask, Place, Written};

#[derive(Debug, Serialize, ToSchema)]
pub struct Secret {
    pub id: Uuid,
    /// Opaque sealing data (the secret's internal id, base64url): what the browser binds a sealed value to.
    pub seal_ref: String,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub name: String,
    pub description: String,
    /// Number of stored versions (`POST .../versions` adds one).
    pub version_count: u32,
    /// Only the workspace's owners and admins, the project's admins and those granted it reach
    /// it (PK-3). Its environment can be restricted as a whole too.
    pub restricted: bool,
    /// A decoy planted by Security watch: every use is refused and raises an alert. Not one of the
    /// workspace's own secrets, so the console's counts leave it out. Only workspace owners and
    /// admins are told: to everyone else a decoy reads `false`, like any real secret, so nobody
    /// who can list secrets can step around it.
    pub decoy: bool,
    /// A dynamic secret: its credential is made when it is used and removed after, so it has no
    /// stored value and no versions, and `POST .../versions` answers `409`.
    pub dynamic: bool,
    /// A cloud role: the gateway assumes a role in the customer's cloud account with its own identity, so there is no
    /// stored value and no versions, and `POST .../versions` answers `409`.
    pub cloud_role: bool,
    /// When an agent last used it through the gateway, to the minute; `null` when never.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_used_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewSecret {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// A cloud role: it stands for a role in a cloud account and never has a value. Only the project's admins make one,
    /// and it is fixed from then on.
    #[serde(default)]
    pub cloud_role: bool,
}

/// Versions of the row's secret (RLS limits it to the bound org), and its restricted flag. Ends
/// with a comma.
macro_rules! version_count_col {
    () => {
        "(SELECT count(*) FROM secret_versions v \
          WHERE v.org_id = secrets.org_id AND v.secret_id = secrets.id) AS version_count, \
          secrets.restricted, secrets.kind = 'honey' AS decoy, \
          secrets.kind = 'dynamic' AS dynamic, \
          secrets.kind = 'cloud_role' AS cloud_role, secrets.last_used_at, "
    };
}

/// The secret as the caller may see it: `decoy` only for those who manage the workspace.
fn for_caller(mut secret: Secret, org: &OrgBinding) -> Secret {
    if !org.has(Permission::DecoysView) {
        secret.decoy = false;
    }
    secret
}

fn from_row(r: &sql::PgRow) -> sql::Result<Secret> {
    let id: Uuid = r.try_get("id")?;
    Ok(Secret {
        id,
        seal_ref: crate::public_id::to_ref(id),
        project_id: r.try_get("project_id")?,
        environment_id: r.try_get("environment_id")?,
        name: r.try_get("name")?,
        description: r.try_get("description")?,
        version_count: u32::try_from(r.try_get::<i64, _>("version_count")?).unwrap_or(u32::MAX),
        restricted: r.try_get("restricted")?,
        decoy: r.try_get("decoy")?,
        dynamic: r.try_get("dynamic")?,
        cloud_role: r.try_get("cloud_role")?,
        last_used_at: super::agents::optional_utc(r, "last_used_at")?,
        created_at: utc(r, "created_at")?,
        updated_at: utc(r, "updated_at")?,
    })
}

#[utoipa::path(
    post,
    path = "/v1/projects/{project_id}/environments/{environment_id}/secrets",
    operation_id = "create_secret",
    tag = "secrets",
    summary = "Create a secret (metadata only, never a value)",
    params(("project_id" = Uuid, Path, description = "Project id"), ("environment_id" = Uuid, Path, description = "Environment id")),
    request_body = NewSecret,
    responses(
        (status = 201, description = "Created", body = Secret, headers(("Location" = String, description = "URL of the new resource"))),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((project_id, environment_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(input): ApiJson<NewSecret>,
) -> Result<Response, ApiError> {
    validate_variable_name(&input.name)?;
    validate_description(&input.description)?;
    let access = state.access(org);
    let secret = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                access
                    .require_environment_write(c, project_id, environment_id, false)
                    .await?;
                if input.cloud_role {
                    access.require(c, project_id, ProjectRole::Admin).await?;
                }
                let row = sql::query(concat!(
                    "INSERT INTO secrets (org_id, project_id, environment_id, name, description, kind) \
                     VALUES ($1, $2, $3, $4, $5, CASE WHEN $6 THEN 'cloud_role' ELSE 'standard' END) RETURNING project_id, environment_id, ",
                    version_count_col!(),
                    common_cols!()
                ))
                .bind(org.org_id)
                .bind(project_id)
                .bind(environment_id)
                .bind(input.name)
                .bind(input.description)
                .bind(input.cloud_role)
                .fetch_one(&mut *c)
                .await?;
                let secret = from_row(&row)?;
                // In the same transaction: a failed append rolls the secret back (gap H-7).
                let event = crate::audit::secret_created(
                    org.actor(),
                    project_id,
                    environment_id,
                    secret.id,
                );
                crate::audit::append(c, org.org_id, &event).await?;
                Ok::<_, ApiError>(secret)
            })
        })
        .await?;
    Ok(created(
        format!(
            "/v1/projects/{project_id}/environments/{environment_id}/secrets/{}",
            secret.id
        ),
        secret,
    ))
}

#[utoipa::path(
    get,
    path = "/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}",
    operation_id = "get_secret",
    tag = "secrets",
    summary = "Get secret metadata",
    params(("project_id" = Uuid, Path, description = "Project id"), ("environment_id" = Uuid, Path, description = "Environment id"), ("secret_id" = Uuid, Path, description = "Secret id")),
    responses(
        (status = 200, description = "OK", body = Secret),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_one(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((project_id, environment_id, secret_id)): ApiPath<(Uuid, Uuid, Uuid)>,
) -> Result<Json<Secret>, ApiError> {
    let access = state.access(org);
    let row = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let reach = access.require_open(c, project_id).await?;
                // Through grants only, just the granted secrets exist (PK-2).
                if reach.granted_only(project_id)
                    && reach
                        .granted(project_id, environment_id, secret_id)
                        .is_none()
                {
                    return Err(ApiError::not_found());
                }
                let row = sql::query(concat!(
                    "SELECT project_id, environment_id, ",
                    version_count_col!(),
                    common_cols!(),
                    " FROM secrets WHERE id = $1 AND project_id = $2 AND environment_id = $3"
                ))
                .bind(secret_id)
                .bind(project_id)
                .bind(environment_id)
                .fetch_optional(c)
                .await?;
                one(row, from_row)
            })
        })
        .await?;
    Ok(Json(for_caller(row, &org)))
}

#[utoipa::path(
    get,
    path = "/v1/projects/{project_id}/environments/{environment_id}/secrets",
    operation_id = "list_secrets",
    tag = "secrets",
    summary = "List secrets",
    params(("project_id" = Uuid, Path, description = "Project id"), ("environment_id" = Uuid, Path, description = "Environment id"), PageParams),
    responses(
        (status = 200, description = "A page of secrets", body = Paged<Secret>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((project_id, environment_id)): ApiPath<(Uuid, Uuid)>,
    ApiQuery(params): ApiQuery<PageParams>,
) -> Result<Json<Paged<Secret>>, ApiError> {
    let page: Page = params.resolve()?;
    let access = state.access(org);
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let reach = access.require_open(c, project_id).await?;
                // Through grants only, just the granted secrets are listed (PK-2).
                let only: Option<Vec<Uuid>> = if reach.granted_only(project_id) {
                    match reach.granted_in(project_id, environment_id) {
                        None => return Err(ApiError::not_found()),
                        Some(_)
                            if reach
                                .granted_environment(project_id, environment_id)
                                .is_some() =>
                        {
                            None
                        }
                        Some(_) => Some(
                            reach
                                .grants
                                .iter()
                                .filter(|g| {
                                    g.project_id == project_id && g.environment_id == environment_id
                                })
                                .filter_map(|g| g.secret_id)
                                .collect(),
                        ),
                    }
                } else {
                    None
                };
                exists_or_404(
                    c,
                    sql::query_scalar(
                        "SELECT 1 FROM environments WHERE id = $1 AND project_id = $2",
                    )
                    .bind(environment_id)
                    .bind(project_id),
                )
                .await?;
                let rows = sql::query(concat!(
                    "SELECT project_id, environment_id, ",
                    version_count_col!(),
                    common_cols!(),
                    " FROM secrets WHERE project_id = $1 AND environment_id = $2 \
                     AND ($3::uuid IS NULL OR id > $3) \
                     AND ($5::uuid[] IS NULL OR id = ANY($5)) ORDER BY id LIMIT $4"
                ))
                .bind(project_id)
                .bind(environment_id)
                .bind(page.after)
                .bind(page.fetch())
                .bind(only)
                .fetch_all(c)
                .await?;
                all(&rows, from_row)
            })
        })
        .await?;
    let rows = rows.into_iter().map(|s| for_caller(s, &org)).collect();
    Ok(Json(Paged::new(rows, page, |s| s.id)))
}

#[utoipa::path(
    get,
    path = "/v1/secrets",
    operation_id = "list_all_secrets",
    tag = "secrets",
    summary = "List the secrets of every environment the caller may open",
    description = "Names and metadata, never values.",
    params(CursorParams),
    responses(
        (status = 200, description = "A page of up to 1000 secrets", body = Paged<Secret>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_all(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(params): ApiQuery<CursorParams>,
) -> Result<Json<Paged<Secret>>, ApiError> {
    let page = params.page()?;
    let access = state.access(org);
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                // Through grants only, just the granted secrets are listed (PK-2), as in `list`.
                let may = access.reach(c).await?.readable();
                let rows = sql::query(concat!(
                    "SELECT project_id, environment_id, ",
                    version_count_col!(),
                    common_cols!(),
                    " FROM secrets WHERE ($1::uuid IS NULL OR id > $1) \
                     AND ($3 OR project_id = ANY($4) OR environment_id = ANY($5) OR id = ANY($6)) \
                     ORDER BY id LIMIT $2"
                ))
                .bind(page.after)
                .bind(page.fetch())
                .bind(may.is_none());
                let may = may.unwrap_or_default();
                let rows = rows
                    .bind(may.projects)
                    .bind(may.environments)
                    .bind(may.secrets)
                    .fetch_all(c)
                    .await?;
                all(&rows, from_row)
            })
        })
        .await?;
    let rows = rows.into_iter().map(|s| for_caller(s, &org)).collect();
    Ok(Json(Paged::new(rows, page, |s| s.id)))
}

#[utoipa::path(
    patch,
    path = "/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}",
    operation_id = "update_secret",
    tag = "secrets",
    summary = "Update secret metadata",
    params(("project_id" = Uuid, Path, description = "Project id"), ("environment_id" = Uuid, Path, description = "Environment id"), ("secret_id" = Uuid, Path, description = "Secret id")),
    request_body = Patch,
    responses(
        (status = 200, description = "OK", body = Secret),
        WriteErrors,
        (status = 403, description = "Email verification required, not allowed, or `approval-required`: the environment's changes need approval, so this one was saved and waits (`change_id`)", body = crate::problem::Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn patch(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((project_id, environment_id, secret_id)): ApiPath<(Uuid, Uuid, Uuid)>,
    ApiJson(input): ApiJson<Patch>,
) -> Result<Json<Secret>, ApiError> {
    input.validate()?;
    let access = state.access(org);
    let row = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                access
                    .require_secret_write(c, project_id, environment_id, secret_id)
                    .await?;
                let before: String = sql::query_scalar(
                    "SELECT name FROM secrets \
                     WHERE id = $1 AND project_id = $2 AND environment_id = $3 FOR UPDATE",
                )
                .bind(secret_id)
                .bind(project_id)
                .bind(environment_id)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                validate_rename(&before, input.name.as_deref(), validate_variable_name)?;
                let renamed = input.name.as_ref().is_some_and(|n| *n != before);
                // A new name breaks whatever reads the old one, so it waits like a new value. A description does not.
                if let Some(name) = input.name.as_ref().filter(|n| **n != before)
                    && secret_changes::required(c, environment_id).await?
                {
                    let at = Place {
                        project_id,
                        environment_id,
                        secret_id,
                    };
                    let ask = Ask::Rename {
                        name: name.clone(),
                        description: input.description,
                    };
                    return Ok(Written::Held(secret_changes::hold(c, org, at, ask).await?));
                }
                let row = sql::query(concat!(
                    "UPDATE secrets SET name = COALESCE($4, name), \
                     description = COALESCE($5, description), updated_at = now() \
                     WHERE id = $1 AND project_id = $2 AND environment_id = $3 \
                     RETURNING project_id, environment_id, ",
                    version_count_col!(),
                    common_cols!()
                ))
                .bind(secret_id)
                .bind(project_id)
                .bind(environment_id)
                .bind(input.name)
                .bind(input.description)
                .fetch_optional(&mut *c)
                .await?;
                if renamed {
                    let event =
                        audit::secret_renamed(org.actor(), project_id, environment_id, secret_id);
                    audit::append(c, org.org_id, &event).await?;
                    // A sync sends the secret under its name.
                    live::note_syncs_due(org.org_id);
                }
                one(row, from_row).map(Written::Done)
            })
        })
        .await?
        .or_refuse()?;
    Ok(Json(for_caller(row, &org)))
}

/// Delete a secret and its versions, with the ledger events, in the caller's transaction. The caller has checked who
/// may.
pub(crate) async fn remove(
    c: &mut sql::PgConnection,
    org_id: Uuid,
    actor: ls_audit::Actor,
    at: Place,
) -> Result<StatusCode, ApiError> {
    // A change that still waits has nothing to apply to any more.
    secret_changes::close_for_deleted(c, org_id, actor, at.secret_id).await?;
    // The MCP servers that sign in with it stop working once it is gone: each one is told below.
    let servers: Vec<Uuid> =
        sql::query_scalar("SELECT id FROM mcp_servers WHERE secret_id = $1 ORDER BY id")
            .bind(at.secret_id)
            .fetch_all(&mut *c)
            .await?;
    let n =
        sql::query("DELETE FROM secrets WHERE id = $1 AND project_id = $2 AND environment_id = $3")
            .bind(at.secret_id)
            .bind(at.project_id)
            .bind(at.environment_id)
            .execute(&mut *c)
            .await?
            .rows_affected();
    let status = deleted_or_404(n)?;
    let event = audit::secret_deleted(actor, at.project_id, at.environment_id, at.secret_id);
    audit::append(c, org_id, &event).await?;
    for server_id in servers {
        let event = audit::mcp_server_secret_deleted(actor, org_id, server_id, at.secret_id);
        audit::append(c, org_id, &event).await?;
    }
    Ok(status)
}

/// Before a project, or one environment of it, is deleted: delete its secrets when the caller asked for that, else `409`
/// when there are any. The caller has checked the project role and who manages production; a restricted secret needs
/// the latter too.
pub(crate) async fn remove_all(
    c: &mut sql::PgConnection,
    access: &Access,
    org: OrgBinding,
    project_id: Uuid,
    environment_id: Option<Uuid>,
    asked: bool,
) -> Result<(), ApiError> {
    let found: Vec<(Uuid, Uuid, bool)> = sql::query_as(
        "SELECT id, environment_id, restricted FROM secrets \
         WHERE project_id = $1 AND ($2::uuid IS NULL OR environment_id = $2) ORDER BY id FOR UPDATE",
    )
    .bind(project_id)
    .bind(environment_id)
    .fetch_all(&mut *c)
    .await?;
    if found.is_empty() {
        return Ok(());
    }
    if !asked {
        return Err(ApiError::conflict(
            "it still has secrets; delete them first, or pass `delete_secrets=true` to delete them with it",
        ));
    }
    if found.iter().any(|(_, _, restricted)| *restricted) {
        super::environments::manages_production(access, c, project_id).await?;
    }
    for (secret_id, environment_id, _) in found {
        let at = Place {
            project_id,
            environment_id,
            secret_id,
        };
        remove(c, org.org_id, org.actor(), at).await?;
    }
    Ok(())
}

#[utoipa::path(
    delete,
    path = "/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}",
    operation_id = "delete_secret",
    tag = "secrets",
    summary = "Delete a secret",
    params(("project_id" = Uuid, Path, description = "Project id"), ("environment_id" = Uuid, Path, description = "Environment id"), ("secret_id" = Uuid, Path, description = "Secret id")),
    responses(
        (status = 204, description = "Deleted"),
        DeleteErrors,
        (status = 403, description = "Email verification required, not allowed, or `approval-required`: the environment's changes need approval, so this one was saved and waits (`change_id`)", body = crate::problem::Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn delete(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((project_id, environment_id, secret_id)): ApiPath<(Uuid, Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let access = state.access(org);
    let status = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                access.require(c, project_id, ProjectRole::Admin).await?;
                // Deleting is writing: a production or restricted secret needs the same reach as a new version.
                let facts = policy::secret_facts(c, project_id, environment_id, secret_id)
                    .await?
                    .ok_or_else(ApiError::not_found)?;
                let reach = access.reach(c).await?;
                policy::check_write(c, &access.caller(), &reach, &facts).await?;
                let at = Place {
                    project_id,
                    environment_id,
                    secret_id,
                };
                // Deleting a name that never had a value changes nothing anyone uses.
                if secret_changes::required(c, environment_id).await? {
                    let in_use: bool = sql::query_scalar(
                        "SELECT kind IN ('dynamic', 'cloud_role') OR EXISTS (SELECT 1 FROM secret_versions v WHERE v.secret_id = s.id) \
                         FROM secrets s WHERE s.id = $1 FOR UPDATE",
                    )
                    .bind(secret_id)
                    .fetch_one(&mut *c)
                    .await?;
                    if in_use {
                        return Ok(Written::Held(
                            secret_changes::hold(c, org, at, Ask::Delete).await?,
                        ));
                    }
                }
                let status = remove(c, org.org_id, org.actor(), at).await?;
                Ok::<_, ApiError>(Written::Done(status))
            })
        })
        .await?
        .or_refuse()?;
    Ok(status)
}

/// What a secret is used for. Deleting it breaks the first three kinds and removes the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecretUsageKind {
    /// An MCP server signs in with it: deleting it leaves the server needing a new secret.
    McpServer,
    /// A gateway binding sends it: its calls fail until it gets another.
    Binding,
    /// An integration connection signs in with it: its syncs fail until it gets another.
    Integration,
    /// An agent's grant to use it: removed with the secret.
    AgentGrant,
    /// A user's or a group's access to it alone: removed with the secret.
    AccessGrant,
    /// A share link that still works: it stops working.
    Share,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SecretUsage {
    pub kind: SecretUsageKind,
    /// The id of what uses it, for an MCP server or an integration, so the console can link to it.
    #[schema(required = true)]
    pub ref_id: Option<String>,
    /// Its name, as the console shows it.
    pub name: String,
    /// Whether it stops working (rather than just being removed) when the secret is deleted.
    pub breaks: bool,
    /// How many uses of this kind there are in all, counted past the list's limit, so the console can say
    /// "50 of 200".
    pub of_kind: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SecretUsages {
    pub items: Vec<SecretUsage>,
}

/// At most this many of each kind are listed; each row's `of_kind` counts them all.
const MAX_USAGES: i64 = 50;

#[utoipa::path(
    get,
    path = "/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/usages",
    operation_id = "list_secret_usages",
    tag = "secrets",
    summary = "What uses a secret, so deleting it can be confirmed knowingly",
    params(("project_id" = Uuid, Path, description = "Project id"), ("environment_id" = Uuid, Path, description = "Environment id"), ("secret_id" = Uuid, Path, description = "Secret id")),
    responses(
        (status = 200, description = "What would break or go first", body = SecretUsages),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn usages(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((project_id, environment_id, secret_id)): ApiPath<(Uuid, Uuid, Uuid)>,
) -> Result<Json<SecretUsages>, ApiError> {
    let access = state.access(org);
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                // Whoever may delete it may see what deleting it does.
                access.require(c, project_id, ProjectRole::Admin).await?;
                let n = sql::query(
                    "SELECT 1 FROM secrets WHERE id = $1 AND project_id = $2 AND environment_id = $3",
                )
                .bind(secret_id)
                .bind(project_id)
                .bind(environment_id)
                .fetch_optional(&mut *c)
                .await?;
                if n.is_none() {
                    return Err(ApiError::not_found());
                }
                let rows = sql::query(
                    "(SELECT 'mcp_server' AS kind, id::text AS ref_id, display_name AS name, count(*) OVER () AS of_kind FROM mcp_servers \
                       WHERE secret_id = $1 ORDER BY display_name LIMIT $2) \
                     UNION ALL (SELECT 'binding', NULL, name, count(*) OVER () FROM gateway_binding_defs \
                       WHERE spec ->> 'secret_id' = $1::text ORDER BY name LIMIT $2) \
                     UNION ALL (SELECT 'integration', i.id::text, name, count(*) OVER () FROM integration_connections i \
                       WHERE EXISTS (SELECT 1 FROM jsonb_each(i.credentials) f WHERE f.value ->> 'secret_id' = $1::text) \
                       ORDER BY name LIMIT $2) \
                     UNION ALL (SELECT 'agent_grant', NULL, a.name, count(*) OVER () FROM agent_grants g JOIN agents a \
                       ON a.org_id = g.org_id AND a.id = g.agent_id \
                       WHERE g.secret_id = $1 AND (g.expires_at IS NULL OR g.expires_at > now()) ORDER BY a.name LIMIT $2) \
                     UNION ALL (SELECT 'access_grant', NULL, coalesce(gr.name, ga.name, 'A user'), count(*) OVER () FROM access_grants ag \
                       LEFT JOIN groups gr ON gr.org_id = ag.org_id AND gr.id = ag.group_id \
                       LEFT JOIN agents ga ON ga.org_id = ag.org_id AND ga.id = ag.agent_id \
                       WHERE ag.secret_id = $1 AND (ag.expires_at IS NULL OR ag.expires_at > now()) LIMIT $2) \
                     UNION ALL (SELECT 'share', NULL, label, count(*) OVER () FROM secret_shares \
                       WHERE secret_id = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now()) \
                         AND (max_views IS NULL OR views < max_views) ORDER BY label LIMIT $2)",
                )
                .bind(secret_id)
                .bind(MAX_USAGES)
                .fetch_all(&mut *c)
                .await?;
                rows.iter()
                    .map(|r| {
                        let kind = match r.try_get::<&str, _>("kind")? {
                            "mcp_server" => SecretUsageKind::McpServer,
                            "binding" => SecretUsageKind::Binding,
                            "integration" => SecretUsageKind::Integration,
                            "agent_grant" => SecretUsageKind::AgentGrant,
                            "access_grant" => SecretUsageKind::AccessGrant,
                            _ => SecretUsageKind::Share,
                        };
                        Ok(SecretUsage {
                            kind,
                            ref_id: r.try_get("ref_id")?,
                            name: r.try_get("name")?,
                            of_kind: r.try_get("of_kind")?,
                            breaks: matches!(
                                kind,
                                SecretUsageKind::McpServer
                                    | SecretUsageKind::Binding
                                    | SecretUsageKind::Integration
                            ),
                        })
                    })
                    .collect::<Result<Vec<_>, ApiError>>()
            })
        })
        .await?;
    Ok(Json(SecretUsages { items }))
}
