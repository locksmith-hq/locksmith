//! Grants for people and groups, and restricted secrets (owner decisions PK-1 to PK-7, 2026-12-05;
//! design `locksmith-roadmap/docs/design/grants-for-people-and-groups.md`).
//!
//! A grant gives one key (a secret) or a whole environment to one member. It adds to what their
//! project role gives and never takes away: a member outside the project sees only what was
//! granted (PK-2). By default it lets them see the key and their agents use it; `can_write` also
//! lets them write new versions (PK-4). Every agent of the person follows it within the gateway's
//! 10-second grant cache (GP-2). Only the workspace's owners and admins and the project's admins
//! give, change and remove grants (PK-6); the giver and the person may also remove one. A grant to
//! a group is the paid build's (groups are Team); every build lists and enforces it.
//!
//! A secret or a whole environment can be restricted (PK-3): the project role alone no longer
//! reaches it, only those who manage the project and those granted it.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use serde::{Deserialize, Deserializer, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{CreateErrors, DeleteErrors, ListErrors, WriteErrors};
use super::{created, utc};
use crate::app::AppState;
use crate::audit::{self, AccessGrantFacts};
use crate::auth::OrgBinding;
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, Row};
use crate::policy;
use crate::problem::ApiError;
use crate::project_access::{Access, Reach};
use crate::public_id::Kind as PublicKind;

/// One key, every secret of one environment, or every secret of a project, given to one member or one group.
#[derive(Debug, Serialize, ToSchema)]
pub struct AccessGrant {
    pub id: Uuid,
    pub project_id: Uuid,
    /// The environment; unset for every environment of the project (new ones included).
    pub environment_id: Option<Uuid>,
    /// The one key; unset for the whole environment or project (new secrets included).
    pub secret_id: Option<Uuid>,
    /// The member it was given to, by user public id (unset for a group, or once the user left the workspace).
    pub user_id: Option<String>,
    /// The member's internal id, for the server's own checks; never sent.
    #[serde(skip)]
    pub(crate) user_key: Option<Uuid>,
    /// The group it was given to (Team; unset for a member).
    pub group_id: Option<Uuid>,
    /// The one agent of the member it was given to: their other agents, and the member, get nothing from it. Unset
    /// when it is the member's own.
    pub agent_id: Option<Uuid>,
    /// Given by a yes to an access request, so it always ends and is removed, not changed.
    pub from_request: bool,
    /// Also writes new versions; otherwise they see it and their agents use it.
    pub can_write: bool,
    /// When it ends by itself; unset until removed.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    /// Not expired.
    pub active: bool,
    pub reason: String,
    /// Public id of the user who gave it.
    pub created_by: Option<String>,
    #[serde(skip)]
    pub(crate) created_by_key: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    /// Whether the caller may renew or change it (they manage its project).
    pub can_manage: bool,
}

/// Most grants one page returns.
const MAX_LIST: i64 = 1000;

#[derive(Debug, Serialize, ToSchema)]
pub struct AccessGrantList {
    pub items: Vec<AccessGrant>,
    /// More exist than one answer lists (at most 1000): read on with `next`.
    pub truncated: bool,
    /// The `cursor` of the next page; absent on the last one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AccessGrantFilter {
    /// Only grants in this project.
    pub project_id: Option<Uuid>,
    /// Only grants to this member (not through a group), by user public id.
    pub user_id: Option<String>,
    /// Only grants on this secret, or on its whole environment.
    pub secret_id: Option<Uuid>,
    /// Opaque cursor: the `next` value of the previous page.
    pub cursor: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewAccessGrant {
    /// The member to give it to (a member of the workspace), by user public id.
    pub user_id: String,
    pub project_id: Uuid,
    /// The environment; omit for every environment of the project, new ones included.
    #[serde(default)]
    pub environment_id: Option<Uuid>,
    /// One key of the environment; omit for every secret of it, new ones included.
    #[serde(default)]
    pub secret_id: Option<Uuid>,
    /// Also write new versions (default: see it and let their agents use it).
    #[serde(default)]
    pub can_write: bool,
    /// Optional end (RFC 3339, in the future). Omit to keep it until removed.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    /// Why, for the record (at most 256 characters).
    #[serde(default)]
    pub reason: String,
}

/// `PATCH` body: renew (a new end, or `null` for until removed) and/or change what it allows.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AccessGrantPatch {
    /// A new end (RFC 3339, in the future), or `null` to keep it until removed. Omit to leave
    /// it as it is.
    #[serde(default, deserialize_with = "some_time")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<Option<OffsetDateTime>>,
    pub can_write: Option<bool>,
}

/// A present field, `null` included, is `Some`; an absent one is `None` (serde's `default`).
fn some_time<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<OffsetDateTime>>, D::Error> {
    time::serde::rfc3339::option::deserialize(d).map(Some)
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Restriction {
    pub restricted: bool,
}

const COLS: &str = "id, project_id, environment_id, secret_id, user_id, group_id, agent_id, \
                    request_id IS NOT NULL AS from_request, can_write, \
                    expires_at, (expires_at IS NULL OR expires_at > now()) AS active, reason, \
                    created_by, created_at, \
                    (SELECT u.public_id FROM users u WHERE u.id = user_id) AS user_public_id, \
                    (SELECT u.public_id FROM users u WHERE u.id = created_by) AS created_by_public_id";

fn from_row(r: &sql::PgRow, can_manage: bool) -> sql::Result<AccessGrant> {
    let expires: Option<OffsetDateTime> = r.try_get("expires_at")?;
    Ok(AccessGrant {
        id: r.try_get("id")?,
        project_id: r.try_get("project_id")?,
        environment_id: r.try_get("environment_id")?,
        secret_id: r.try_get("secret_id")?,
        user_id: r.try_get("user_public_id")?,
        user_key: r.try_get("user_id")?,
        group_id: r.try_get("group_id")?,
        agent_id: r.try_get("agent_id")?,
        from_request: r.try_get("from_request")?,
        can_write: r.try_get("can_write")?,
        expires_at: expires.map(|t| t.to_offset(time::UtcOffset::UTC)),
        active: r.try_get("active")?,
        reason: r.try_get("reason")?,
        created_by: r.try_get("created_by_public_id")?,
        created_by_key: r.try_get("created_by")?,
        created_at: utc(r, "created_at")?,
        can_manage,
    })
}

fn facts(g: &AccessGrant) -> AccessGrantFacts {
    AccessGrantFacts {
        grant_id: g.id,
        project_id: g.project_id,
        environment_id: g.environment_id,
        secret_id: g.secret_id,
        user: g.user_key,
        group: g.group_id,
        can_write: g.can_write,
        expires_at: g.expires_at,
    }
}

pub(crate) fn check_expiry(t: Option<OffsetDateTime>) -> Result<(), ApiError> {
    if t.is_some_and(|t| t <= OffsetDateTime::now_utc()) {
        return Err(ApiError::validation("`expires_at` must be in the future"));
    }
    Ok(())
}

/// `404` unless the caller may open the project; `403 policy-denied` unless they manage it
/// (PK-6). Returns their reach.
pub(crate) async fn require_manager(
    c: &mut PgConnection,
    access: &Access,
    project_id: Uuid,
) -> Result<Reach, ApiError> {
    policy::require_project_manager(c, access, project_id, |_| policy::grant_managers_only()).await
}

/// The groups the caller is in.
async fn my_groups(c: &mut PgConnection, user: Option<Uuid>) -> Result<Vec<Uuid>, ApiError> {
    let Some(user) = user else {
        return Ok(Vec::new());
    };
    Ok(
        sql::query_scalar("SELECT group_id FROM group_members WHERE user_id = $1")
            .bind(user)
            .fetch_all(c)
            .await?,
    )
}

#[utoipa::path(
    get,
    path = "/v1/access-grants",
    operation_id = "list_access_grants",
    tag = "grants",
    summary = "Keys and environments given to people and groups (expired ones included)",
    description = "Lists the grants on projects the caller manages, and the grants to the caller or to one of their groups.",
    params(AccessGrantFilter),
    responses(
        (status = 200, description = "OK", body = AccessGrantList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(filter): ApiQuery<AccessGrantFilter>,
) -> Result<Json<AccessGrantList>, ApiError> {
    let access = state.access(org);
    let after = super::after(filter.cursor.as_deref())?;
    let (items, next) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let scope = access.scope(c).await?;
                let caller = access.caller();
                let groups = my_groups(c, caller.user).await?;
                let user_filter = PublicKind::User
                    .resolve_opt(c, filter.user_id.as_deref())
                    .await?;
                let rows = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
                    "SELECT {COLS} FROM access_grants g \
                     WHERE ($1::uuid IS NULL OR project_id = $1) \
                     AND ($2::uuid IS NULL OR user_id = $2) \
                     AND ($3::uuid IS NULL OR secret_id = $3 OR (secret_id IS NULL AND \
                       environment_id = (SELECT environment_id FROM secrets WHERE id = $3)) \
                       OR (environment_id IS NULL AND \
                       project_id = (SELECT project_id FROM secrets WHERE id = $3))) \
                     AND ($5::uuid IS NULL OR id > $5) \
                     ORDER BY id LIMIT $4"
                )))
                .bind(filter.project_id)
                .bind(user_filter)
                .bind(filter.secret_id)
                .bind(MAX_LIST + 1)
                .bind(after)
                .fetch_all(&mut *c)
                .await?;
                // Cut before the rows the caller may not see are left out: a page may hold fewer, or none.
                let mut rows = rows;
                let next = super::cut_page(&mut rows, MAX_LIST)?;
                let mut items = Vec::with_capacity(rows.len());
                for r in &rows {
                    let project_id: Uuid = r.try_get("project_id")?;
                    let user_id: Option<Uuid> = r.try_get("user_id")?;
                    let group_id: Option<Uuid> = r.try_get("group_id")?;
                    let manages = policy::manages_production(&caller, &scope, project_id);
                    let mine = (user_id.is_some() && user_id == caller.user)
                        || group_id.is_some_and(|g| groups.contains(&g));
                    if manages || mine {
                        items.push(from_row(r, manages)?);
                    }
                }
                Ok::<_, ApiError>((items, next))
            })
        })
        .await?;
    Ok(Json(AccessGrantList {
        items,
        truncated: next.is_some(),
        next,
    }))
}

#[utoipa::path(
    post,
    path = "/v1/access-grants",
    operation_id = "give_access_grant",
    tag = "grants",
    summary = "Give a member one key or a whole environment (workspace owners and admins, project admins)",
    description = "Adds to the member's project role: a member outside the project sees only what was given. Every agent the member connected follows it within the gateway's 10-second grant cache. Giving it again replaces what it allows, its end and reason.",
    request_body = NewAccessGrant,
    responses(
        (status = 201, description = "Given", body = AccessGrant, headers(("Location" = String, description = "URL of the new resource"))),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn give(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewAccessGrant>,
) -> Result<Response, ApiError> {
    check_expiry(input.expires_at)?;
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
                require_manager(c, &access, input.project_id).await?;
                let target = Target {
                    project_id: input.project_id,
                    environment_id: input.environment_id,
                    secret_id: input.secret_id,
                };
                if !target_exists(c, &target).await? {
                    return Err(ApiError::not_found());
                }
                let user_id = PublicKind::User
                    .resolve_input(
                        c,
                        &input.user_id,
                        "`user_id` must be a member of the workspace",
                    )
                    .await?;
                give_member(
                    c,
                    &org,
                    user_id,
                    &target,
                    input.can_write,
                    input.expires_at,
                    &input.reason,
                )
                .await
            })
        })
        .await?;
    tracing::info!(grant_id = %given.id, project_id = %given.project_id, "access grant given");
    Ok(created(format!("/v1/access-grants/{}", given.id), given))
}

/// What a grant reaches: one key, every secret of one environment, or every secret of a project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Target {
    pub project_id: Uuid,
    pub environment_id: Option<Uuid>,
    pub secret_id: Option<Uuid>,
}

/// Whether the target exists: the secret in that environment and project, the environment in that project, or the
/// project. A key needs its environment.
pub(crate) async fn target_exists(c: &mut PgConnection, t: &Target) -> Result<bool, ApiError> {
    let found: Option<i32> =
        match (t.environment_id, t.secret_id) {
            (Some(env), Some(secret)) => sql::query_scalar(
                "SELECT 1 FROM secrets WHERE id = $1 AND project_id = $2 AND environment_id = $3",
            )
            .bind(secret)
            .bind(t.project_id)
            .bind(env)
            .fetch_optional(&mut *c)
            .await?,
            (None, Some(_)) => None,
            (Some(env), None) => {
                sql::query_scalar("SELECT 1 FROM environments WHERE id = $1 AND project_id = $2")
                    .bind(env)
                    .bind(t.project_id)
                    .fetch_optional(&mut *c)
                    .await?
            }
            (None, None) => {
                sql::query_scalar("SELECT 1 FROM projects WHERE id = $1")
                    .bind(t.project_id)
                    .fetch_optional(&mut *c)
                    .await?
            }
        };
    Ok(found.is_some())
}

/// Whether every target exists ([`target_exists`]), in one statement whatever their count. `targets` holds no
/// duplicates.
pub(crate) async fn targets_exist(
    c: &mut PgConnection,
    targets: &[Target],
) -> Result<bool, ApiError> {
    let projects: Vec<Uuid> = targets.iter().map(|t| t.project_id).collect();
    let envs: Vec<Option<Uuid>> = targets.iter().map(|t| t.environment_id).collect();
    let secrets: Vec<Option<Uuid>> = targets.iter().map(|t| t.secret_id).collect();
    let found: i64 = sql::query_scalar(
        "SELECT count(*) FROM unnest($1::uuid[], $2::uuid[], $3::uuid[]) AS t(p, e, s) WHERE \
           (t.s IS NOT NULL AND t.e IS NOT NULL AND EXISTS (SELECT 1 FROM secrets x \
              WHERE x.id = t.s AND x.project_id = t.p AND x.environment_id = t.e)) \
           OR (t.s IS NULL AND t.e IS NOT NULL AND EXISTS (SELECT 1 FROM environments x \
              WHERE x.id = t.e AND x.project_id = t.p)) \
           OR (t.s IS NULL AND t.e IS NULL AND EXISTS (SELECT 1 FROM projects x WHERE x.id = t.p))",
    )
    .bind(&projects)
    .bind(&envs)
    .bind(&secrets)
    .fetch_one(&mut *c)
    .await?;
    Ok(usize::try_from(found).is_ok_and(|n| n == targets.len()))
}

/// Give a member the target (or give it again, replacing what it allows, its end and reason), and record it. The
/// caller has checked that the giver manages the project and that the target exists.
pub(crate) async fn give_member(
    c: &mut PgConnection,
    org: &OrgBinding,
    user_id: Uuid,
    target: &Target,
    can_write: bool,
    expires_at: Option<OffsetDateTime>,
    reason: &str,
) -> Result<AccessGrant, ApiError> {
    let member: Option<i32> = sql::query_scalar("SELECT 1 FROM memberships WHERE user_id = $1")
        .bind(user_id)
        .fetch_optional(&mut *c)
        .await?;
    if member.is_none() {
        return Err(ApiError::validation(
            "`user_id` must be a member of the workspace",
        ));
    }
    let row = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
        "INSERT INTO access_grants (org_id, project_id, environment_id, secret_id, \
           user_id, can_write, expires_at, reason, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT ON CONSTRAINT access_grants_target_key \
         DO UPDATE SET can_write = $6, expires_at = $7, reason = $8, created_by = $9, \
           created_at = now() \
         RETURNING {COLS}"
    )))
    .bind(org.org_id)
    .bind(target.project_id)
    .bind(target.environment_id)
    .bind(target.secret_id)
    .bind(user_id)
    .bind(can_write)
    .bind(expires_at)
    .bind(reason)
    .bind(org.user)
    .fetch_one(&mut *c)
    .await?;
    let given = from_row(&row, true)?;
    audit::append(
        c,
        org.org_id,
        &audit::access_grant_given(org.actor(), &facts(&given)),
    )
    .await?;
    Ok(given)
}

#[utoipa::path(
    patch,
    path = "/v1/access-grants/{grant_id}",
    operation_id = "change_access_grant",
    tag = "grants",
    summary = "Renew a grant or change what it allows (workspace owners and admins, project admins)",
    params(("grant_id" = Uuid, Path, description = "Grant id")),
    request_body = AccessGrantPatch,
    responses(
        (status = 200, description = "OK", body = AccessGrant),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn change(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(grant_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<AccessGrantPatch>,
) -> Result<Json<AccessGrant>, ApiError> {
    if input.expires_at.is_none() && input.can_write.is_none() {
        return Err(ApiError::validation(
            "provide `expires_at` and/or `can_write` to change",
        ));
    }
    check_expiry(input.expires_at.flatten())?;
    let access = state.access(org);
    let changed = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let (project_id, from_request): (Uuid, bool) = sql::query_as(
                    "SELECT project_id, request_id IS NOT NULL FROM access_grants WHERE id = $1",
                )
                .bind(grant_id)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                require_manager(c, &access, project_id).await?;
                if from_request {
                    return Err(ApiError::conflict(
                        "this access came from a request: remove it, or give the access yourself",
                    ));
                }
                let row = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
                    "UPDATE access_grants SET \
                       expires_at = CASE WHEN $2 THEN $3 ELSE expires_at END, \
                       can_write = COALESCE($4, can_write) \
                     WHERE id = $1 RETURNING {COLS}"
                )))
                .bind(grant_id)
                .bind(input.expires_at.is_some())
                .bind(input.expires_at.flatten())
                .bind(input.can_write)
                .fetch_one(&mut *c)
                .await?;
                let changed = from_row(&row, true)?;
                audit::append(
                    c,
                    org.org_id,
                    &audit::access_grant_changed(org.actor(), &facts(&changed)),
                )
                .await?;
                Ok::<_, ApiError>(changed)
            })
        })
        .await?;
    Ok(Json(changed))
}

#[utoipa::path(
    delete,
    path = "/v1/access-grants/{grant_id}",
    operation_id = "remove_access_grant",
    tag = "grants",
    summary = "Remove a grant (those who manage its project, its giver, or the member it was given to)",
    description = "The member's agents lose what it gave within the gateway's 10-second grant cache.",
    params(("grant_id" = Uuid, Path, description = "Grant id")),
    responses(
        (status = 204, description = "Removed"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn remove(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(grant_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let access = state.access(org);
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { remove_as(c, &org, &access, org.actor(), grant_id).await })
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Remove a grant for those who may (see [`remove`]), as `actor`. One to a single agent is also removed by whoever may
/// stop any agent.
pub(crate) async fn remove_as(
    c: &mut PgConnection,
    org: &OrgBinding,
    access: &Access,
    actor: ls_audit::Actor,
    grant_id: Uuid,
) -> Result<(), ApiError> {
    let row = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
        "SELECT {COLS} FROM access_grants WHERE id = $1"
    )))
    .bind(grant_id)
    .fetch_optional(&mut *c)
    .await?
    .ok_or_else(ApiError::not_found)?;
    let grant = from_row(&row, false)?;
    let scope = access.scope(c).await?;
    let caller = access.caller();
    let manages = policy::manages_production(&caller, &scope, grant.project_id);
    let own = caller.user.is_some()
        && (grant.user_key == caller.user || grant.created_by_key == caller.user);
    let stops = grant.agent_id.is_some() && org.has(Permission::AgentsStop);
    if !manages && !own && !stops {
        // A grant the caller may not see does not exist for them.
        let groups = my_groups(c, caller.user).await?;
        if grant.group_id.is_some_and(|g| groups.contains(&g)) {
            return Err(policy::grant_managers_only());
        }
        return Err(ApiError::not_found());
    }
    sql::query("DELETE FROM access_grants WHERE id = $1")
        .bind(grant_id)
        .execute(&mut *c)
        .await?;
    let event = audit::access_grant_removed(actor, &facts(&grant));
    audit::append(c, org.org_id, &audit::for_one_agent(event, grant.agent_id)).await?;
    Ok(())
}

#[utoipa::path(
    put,
    path = "/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/restricted",
    operation_id = "set_secret_restricted",
    tag = "grants",
    summary = "Restrict a secret, or open it to the project again (workspace owners and admins, project admins)",
    description = "A restricted secret is reached only by those who manage the project and those granted it; the project still sees its name.",
    params(
        ("project_id" = Uuid, Path, description = "Project id"),
        ("environment_id" = Uuid, Path, description = "Environment id"),
        ("secret_id" = Uuid, Path, description = "Secret id"),
    ),
    request_body = Restriction,
    responses(
        (status = 200, description = "OK", body = Restriction),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn restrict_secret(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((project_id, environment_id, secret_id)): ApiPath<(Uuid, Uuid, Uuid)>,
    ApiJson(input): ApiJson<Restriction>,
) -> Result<Json<Restriction>, ApiError> {
    restrict(
        state,
        org,
        project_id,
        environment_id,
        Some(secret_id),
        input,
    )
    .await
}

#[utoipa::path(
    put,
    path = "/v1/projects/{project_id}/environments/{environment_id}/restricted",
    operation_id = "set_environment_restricted",
    tag = "grants",
    summary = "Restrict every secret of an environment, or open them again (workspace owners and admins, project admins)",
    params(
        ("project_id" = Uuid, Path, description = "Project id"),
        ("environment_id" = Uuid, Path, description = "Environment id"),
    ),
    request_body = Restriction,
    responses(
        (status = 200, description = "OK", body = Restriction),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn restrict_environment(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((project_id, environment_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(input): ApiJson<Restriction>,
) -> Result<Json<Restriction>, ApiError> {
    restrict(state, org, project_id, environment_id, None, input).await
}

async fn restrict(
    state: AppState,
    org: OrgBinding,
    project_id: Uuid,
    environment_id: Uuid,
    secret_id: Option<Uuid>,
    input: Restriction,
) -> Result<Json<Restriction>, ApiError> {
    let access = state.access(org);
    let restricted = input.restricted;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                require_manager(c, &access, project_id).await?;
                let n = match secret_id {
                    Some(s) => sql::query(
                        "UPDATE secrets SET restricted = $4, updated_at = now() \
                         WHERE id = $1 AND project_id = $2 AND environment_id = $3",
                    )
                    .bind(s)
                    .bind(project_id)
                    .bind(environment_id)
                    .bind(restricted),
                    None => sql::query(
                        "UPDATE environments SET restricted = $3, updated_at = now() \
                         WHERE id = $1 AND project_id = $2",
                    )
                    .bind(environment_id)
                    .bind(project_id)
                    .bind(restricted),
                }
                .execute(&mut *c)
                .await?
                .rows_affected();
                if n == 0 {
                    return Err(ApiError::not_found());
                }
                let event = audit::restriction_changed(
                    org.actor(),
                    org.org_id,
                    project_id,
                    environment_id,
                    secret_id,
                    restricted,
                );
                audit::append(c, org.org_id, &event).await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    tracing::info!(project_id = %project_id, restricted, "restriction changed");
    Ok(Json(Restriction { restricted }))
}
