//! Connections: who sees them, and reading them.

use super::*;

// ---- connections ----

#[derive(Debug, Serialize, ToSchema)]
pub struct Connection {
    pub id: Uuid,
    /// The project it belongs to; `null` for a connection of the workspace, which owners and admins manage.
    pub project_id: Option<Uuid>,
    pub name: String,
    pub provider: String,
    pub auth_method: String,
    /// The provider's settings (not secret).
    pub config: BTreeMap<String, String>,
    /// Sign-in fields: secrets by id, plain values for fields that are not secret.
    pub credentials: BTreeMap<String, CredentialRef>,
    /// How many syncs use it, in every project it is shared with.
    pub syncs: i64,
    /// The other projects whose syncs may use it (its home is `project_id`). Only the home project's managers change
    /// or remove the connection; with no home, workspace owners and admins do.
    pub shared_with: Vec<Uuid>,
    /// Every project of the workspace may use it, those made later included; `shared_with` then adds nothing.
    pub all_projects: bool,
    /// When the gateway last signed in with its current settings. Unset for a connection saved before connections
    /// were checked.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub checked_at: Option<OffsetDateTime>,
    /// Whether the gateway can still sign in with it: `ok`, `failing` (see `status_reason`) or `unchecked`.
    #[schema(example = "ok")]
    pub status: String,
    /// Why it is failing, as a fixed code (`auth`, `decrypt`, `not_found`...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_reason: Option<String>,
    /// What to fix, in words, when it is failing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_message: Option<String>,
    /// When the status was last learned.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub status_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ConnectionList {
    pub items: Vec<Connection>,
    /// More exist than one answer lists (at most 500).
    pub truncated: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewConnection {
    /// The project it belongs to. Without it the connection belongs to the workspace and needs no project at all: only
    /// owners and admins make one, and it signs in with a token or sign-in sealed for the workspace
    /// (`/v1/integrations/credentials`, `/v1/integrations/oauth-flows`), never with a project's secret.
    #[serde(default)]
    pub project_id: Option<Uuid>,
    /// 1 to 100 characters, unique in the project, or among the connections with no project.
    pub name: String,
    /// A provider id from `GET /v1/integrations/providers`.
    pub provider: String,
    /// One of the provider's sign-in methods.
    pub auth_method: String,
    #[serde(default)]
    pub config: BTreeMap<String, String>,
    #[serde(default)]
    pub credentials: BTreeMap<String, CredentialRef>,
    /// Whether every project of the workspace may use it, in any environment. Without it: yes for a connection with no
    /// project, otherwise only `project_id`. Only owners and admins may set it.
    #[serde(default)]
    pub all_projects: Option<bool>,
}

/// Only the fields given change; `config` and `credentials` are replaced as a whole.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConnectionUpdate {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub config: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub credentials: Option<BTreeMap<String, CredentialRef>>,
}

const CONNECTION_COLS: &str = "c.id, c.project_id, c.name, c.provider, c.auth_method, c.config::text AS config, \
     c.credentials::text AS credentials, \
     c.checked_at, c.status, c.status_reason, c.status_at, c.created_at, c.updated_at, c.all_projects, \
     (SELECT count(*) FROM integration_syncs y WHERE y.org_id = c.org_id AND y.connection_id = c.id) AS syncs, \
     ARRAY(SELECT s.project_id FROM integration_connection_projects s \
           WHERE s.org_id = c.org_id AND s.connection_id = c.id ORDER BY s.created_at, s.project_id) AS shared_with \
     FROM integration_connections c";

fn connection_row(r: &PgRow) -> sql::Result<Connection> {
    Ok(Connection {
        id: r.try_get("id")?,
        project_id: r.try_get("project_id")?,
        name: r.try_get("name")?,
        provider: r.try_get("provider")?,
        auth_method: r.try_get("auth_method")?,
        config: from_json(r.try_get("config")?),
        credentials: from_json(r.try_get("credentials")?),
        syncs: r.try_get("syncs")?,
        shared_with: r.try_get("shared_with")?,
        all_projects: r.try_get("all_projects")?,
        checked_at: r
            .try_get::<Option<OffsetDateTime>, _>("checked_at")?
            .map(|t| t.to_offset(time::UtcOffset::UTC)),
        status: r.try_get("status")?,
        status_message: r
            .try_get::<Option<String>, _>("status_reason")?
            .map(|reason| {
                let provider: String = r.try_get("provider").unwrap_or_default();
                let name =
                    ls_providers::registry::find(&provider).map_or(provider, |m| m.name.clone());
                check_refused(&name, &reason)
            }),
        status_reason: r.try_get("status_reason")?,
        status_at: r
            .try_get::<Option<OffsetDateTime>, _>("status_at")?
            .map(|t| t.to_offset(time::UtcOffset::UTC)),
        created_at: utc(r, "created_at")?,
        updated_at: utc(r, "updated_at")?,
    })
}

pub(super) async fn read_connection(
    c: &mut PgConnection,
    id: Uuid,
) -> Result<Connection, ApiError> {
    let row = sql::query(AssertSqlSafe(format!(
        "SELECT {CONNECTION_COLS} WHERE c.id = $1"
    )))
    .bind(id)
    .fetch_optional(&mut *c)
    .await?
    .ok_or_else(ApiError::not_found)?;
    Ok(connection_row(&row)?)
}

/// Locks connection `id` until the transaction ends, so a change to the projects it is shared with and a sync made on
/// it in one of them do not both pass on what the other is about to change.
pub(crate) async fn lock_connection(c: &mut PgConnection, id: Uuid) -> Result<(), ApiError> {
    sql::query("SELECT 1 FROM integration_connections WHERE id = $1 FOR UPDATE")
        .bind(id)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// Whether `project_id` (a project of the workspace) may use connection `conn`: it is the connection's home, the
/// connection is for every project, or it is shared with this one.
pub(super) fn usable_in(conn: &Connection, project_id: Uuid) -> bool {
    conn.all_projects
        || conn.project_id == Some(project_id)
        || conn.shared_with.contains(&project_id)
}

/// The most projects [`require_user_of`] tries for a connection of the whole workspace.
const MAX_USER_PROJECTS: i64 = 500;

/// Refuses unless the caller manages a project that may use `conn` (its home, one it is shared with, or any project
/// for a connection of the whole workspace), or, for one with no home, the workspace's connections: enough to check it
/// or list a picker's choices through it, never to change it.
pub(super) async fn require_user_of(
    c: &mut PgConnection,
    access: &Access,
    org: OrgBinding,
    conn: &Connection,
) -> Result<(), ApiError> {
    if conn.project_id.is_none() && org.has(Permission::ConnectionsManage) {
        return Ok(());
    }
    let mut projects: Vec<Uuid> = conn
        .project_id
        .into_iter()
        .chain(conn.shared_with.iter().copied())
        .collect();
    if conn.all_projects {
        let rest: Vec<Uuid> = sql::query_scalar(
            "SELECT id FROM projects WHERE id <> ALL($1) ORDER BY created_at, id LIMIT $2",
        )
        .bind(&projects)
        .bind(MAX_USER_PROJECTS)
        .fetch_all(&mut *c)
        .await?;
        projects.extend(rest);
    }
    let mut last = None;
    for project in projects {
        match require_manager(c, access, project).await {
            Ok(()) => return Ok(()),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(ApiError::not_found))
}

pub(super) fn connection_facts(org_id: Uuid, c: &Connection) -> IntegrationFacts {
    IntegrationFacts {
        org_id,
        project_id: c.project_id,
        connection_id: c.id,
        provider: c.provider.clone(),
        sync: None,
    }
}

#[utoipa::path(
    get,
    path = "/v1/projects/{project_id}/connections",
    operation_id = "list_connections",
    tag = "integrations",
    summary = "A project's connections to other systems: its own, those for every project and those shared with it (those who manage the project)",
    params(("project_id" = Uuid, Path, description = "Project id")),
    responses(
        (status = 200, description = "By name", body = ConnectionList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_connections(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(project_id): ApiPath<Uuid>,
) -> Result<Json<ConnectionList>, ApiError> {
    let access = state.access(org);
    let list = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                require_manager(c, &access, project_id).await?;
                let rows = sql::query(AssertSqlSafe(format!(
                    "SELECT {CONNECTION_COLS} WHERE c.project_id = $1 OR c.all_projects OR EXISTS ( \
                         SELECT 1 FROM integration_connection_projects s \
                         WHERE s.org_id = c.org_id AND s.connection_id = c.id AND s.project_id = $1) \
                     ORDER BY lower(c.name), c.id LIMIT $2"
                )))
                .bind(project_id)
                .bind(MAX_LIST + 1)
                .fetch_all(&mut *c)
                .await?;
                connection_list(rows)
            })
        })
        .await?;
    Ok(Json(list))
}

#[utoipa::path(
    get,
    path = "/v1/connections",
    operation_id = "list_workspace_connections",
    tag = "integrations",
    summary = "Every connection of the workspace, with a project or without (owners and admins)",
    responses(
        (status = 200, description = "By name", body = ConnectionList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_workspace_connections(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<ConnectionList>, ApiError> {
    org.require(Permission::ConnectionsManage)?;
    let list = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows = sql::query(AssertSqlSafe(format!(
                    "SELECT {CONNECTION_COLS} ORDER BY lower(c.name), c.id LIMIT $1"
                )))
                .bind(MAX_LIST + 1)
                .fetch_all(&mut *c)
                .await?;
                connection_list(rows)
            })
        })
        .await?;
    Ok(Json(list))
}

/// Rows of `CONNECTION_COLS`, read with a limit one over [`MAX_LIST`].
fn connection_list(mut rows: Vec<sql::PgRow>) -> Result<ConnectionList, ApiError> {
    let truncated = super::super::cap(&mut rows, MAX_LIST);
    let items = rows
        .iter()
        .map(connection_row)
        .collect::<sql::Result<_>>()?;
    Ok(ConnectionList { items, truncated })
}

/// The refusal when one who is not a workspace owner or admin asks for a connection of every project.
pub(super) fn workspace_admins_only() -> ApiError {
    ApiError::new(
        crate::problem::Kind::PolicyDenied,
        "Only workspace owners and admins connect every project of the workspace; leave out `all_projects` to connect this project.",
    )
}

/// Whether this caller decides where secrets go: an owner or admin of the workspace (or the dev
/// header, which stands for one).
pub(super) fn decides_targets(org: OrgBinding) -> bool {
    org.has(Permission::ConnectionsManage)
}
