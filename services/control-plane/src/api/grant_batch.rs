//! Give access to many at once (Give access rework, 2026-12-06): any mix of users and agents, on any mix of single
//! keys, whole environments and whole projects, in one call and one transaction. Every grant it makes is its own
//! ledger event; if any one of them is refused, nothing is given.
//!
//! * A user gets an access grant per target (PK-1 to PK-7): only those who manage the target's project give it
//!   (PK-6). A whole environment or project includes secrets (and, for a project, environments) added later.
//! * An agent gets a relay grant per key, under the same rules as one grant (you can only give what you may use;
//!   production and restricted only by those who manage the project). A whole environment or project is an agent
//!   scope grant (migration 0055) that the gateway sees expanded to one grant per secret, new secrets included. A
//!   whole project, or a restricted environment, is given only by those who manage the project; a production
//!   environment too, while `protect_production` is on. A person's agent follows its user (GP-2), so it takes
//!   keys only: give the user the environment instead.
//! * An agent identity's grant that names no end lasts six months (GP-7).

use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::access_grants::{self, AccessGrant, Target};
use super::agents::{self, AgentGrant};
use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{CreateErrors, DeleteErrors, ListErrors};
use super::{created, deleted_or_404, utc};
use crate::agent_rights;
use crate::app::AppState;
use crate::audit;
use crate::auth::OrgBinding;
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, Row};
use crate::policy::{self, PolicyKey};
use crate::problem::ApiError;
use crate::project_access::{Caller, ProjectRole, Reach};
use crate::public_id::Kind as PublicKind;

/// The most users and agents one call gives to, and the most targets.
const MAX_SUBJECTS: usize = 100;
const MAX_TARGETS: usize = 500;
/// The most grants one call makes (subjects times targets).
const MAX_GRANTS: usize = 5_000;

/// What to give: one key (`secret_id` with its `environment_id`), every secret of an environment (`environment_id`
/// only), or every secret of every environment of a project (neither).
#[derive(Debug, Clone, Copy, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GrantTarget {
    pub project_id: Uuid,
    #[serde(default)]
    pub environment_id: Option<Uuid>,
    #[serde(default)]
    pub secret_id: Option<Uuid>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewGrants {
    /// Members of the workspace to give to, by user public id.
    #[serde(default)]
    pub users: Vec<String>,
    /// Agents to give to.
    #[serde(default)]
    pub agents: Vec<Uuid>,
    pub targets: Vec<GrantTarget>,
    /// Users also write new versions (agents only relay).
    #[serde(default)]
    pub can_write: bool,
    /// Optional end (RFC 3339, in the future). Omit to keep it until removed; an agent identity's grant then lasts
    /// six months while `agent_identity_grants_expire` is on.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    /// Why, for the record (at most 256 characters).
    #[serde(default)]
    pub reason: String,
}

/// An agent's relay use of every secret of one environment, or of every environment of a project, secrets added
/// later included.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentScopeGrant {
    pub id: Uuid,
    pub agent_id: Uuid,
    pub project_id: Uuid,
    /// Unset for every environment of the project.
    pub environment_id: Option<Uuid>,
    /// Restricted secrets are included (the giver managed the project); otherwise they are left out.
    pub includes_restricted: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    /// Not expired.
    pub active: bool,
    pub reason: String,
    /// Public id of the user who gave it.
    pub created_by: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    /// Limits on this grant (agent data model v2, V5); `null` for none.
    #[schema(value_type = Option<ls_agent_token::limits::Limits>, required = true)]
    pub limits: Option<ls_agent_token::limits::Limits>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AgentScopeGrantList {
    pub items: Vec<AgentScopeGrant>,
}

/// What one call gave.
#[derive(Debug, Serialize, ToSchema)]
pub struct GivenGrants {
    /// Given to users (new or given again).
    pub access_grants: Vec<AccessGrant>,
    /// Keys given to agents.
    pub agent_grants: Vec<AgentGrant>,
    /// Whole environments and projects given to agents (new or given again).
    pub scope_grants: Vec<AgentScopeGrant>,
    /// Agent and target pairs left as they were: the agent already held relay use of the key, or a grant of the environment or project that lasts longer than the caller could give.
    pub unchanged: u32,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ScopeGrantFilter {
    /// Only this agent's.
    pub agent_id: Option<Uuid>,
}

const SCOPE_COLS: &str = "id, agent_id, project_id, environment_id, includes_restricted, expires_at, \
                          (expires_at IS NULL OR expires_at > now()) AS active, reason, created_by, created_at, \
                          (SELECT u.public_id FROM users u WHERE u.id = created_by) AS created_by_public_id, \
                          limits::text AS limits";

fn scope_from_row(r: &sql::PgRow) -> sql::Result<AgentScopeGrant> {
    let expires: Option<OffsetDateTime> = r.try_get("expires_at")?;
    Ok(AgentScopeGrant {
        id: r.try_get("id")?,
        agent_id: r.try_get("agent_id")?,
        project_id: r.try_get("project_id")?,
        environment_id: r.try_get("environment_id")?,
        includes_restricted: r.try_get("includes_restricted")?,
        expires_at: expires.map(|t| t.to_offset(time::UtcOffset::UTC)),
        active: r.try_get("active")?,
        reason: r.try_get("reason")?,
        created_by: r.try_get("created_by_public_id")?,
        created_at: utc(r, "created_at")?,
        limits: agents::limits_from_row(r)?,
    })
}

fn dedupe<T: Ord + Copy>(v: &[T]) -> Vec<T> {
    let mut seen = BTreeSet::new();
    v.iter().copied().filter(|x| seen.insert(*x)).collect()
}

fn check_input(input: &NewGrants) -> Result<(), ApiError> {
    access_grants::check_expiry(input.expires_at)?;
    if input.reason.chars().count() > 256 {
        return Err(ApiError::validation(
            "`reason` must be at most 256 characters",
        ));
    }
    let subjects = input.users.len() + input.agents.len();
    if subjects == 0 {
        return Err(ApiError::validation("give to at least one user or agent"));
    }
    if input.targets.is_empty() {
        return Err(ApiError::validation(
            "`targets` must name at least one key, environment or project",
        ));
    }
    if subjects > MAX_SUBJECTS || input.targets.len() > MAX_TARGETS {
        return Err(ApiError::validation(format!(
            "at most {MAX_SUBJECTS} users and agents and {MAX_TARGETS} targets in one call"
        )));
    }
    if subjects * input.targets.len() > MAX_GRANTS {
        return Err(ApiError::validation(format!(
            "at most {MAX_GRANTS} grants in one call"
        )));
    }
    if input
        .targets
        .iter()
        .any(|t| t.secret_id.is_some() && t.environment_id.is_none())
    {
        return Err(ApiError::validation(
            "a target with `secret_id` needs its `environment_id`",
        ));
    }
    Ok(())
}

/// Whether the caller may give an agent every secret of the environment, or of the project (`None`). Returns
/// whether the grant includes restricted secrets (the caller manages the project).
pub(crate) async fn check_give_scope(
    c: &mut PgConnection,
    reach: &Reach,
    caller: &Caller,
    project_id: Uuid,
    environment_id: Option<Uuid>,
) -> Result<bool, ApiError> {
    let manages = policy::manages_production(caller, &reach.scope, project_id);
    if manages {
        return Ok(true);
    }
    let Some(environment_id) = environment_id else {
        // A whole project spans production and restricted environments, now and later.
        return Err(policy::grant_managers_only());
    };
    let (restricted, production): (bool, bool) = sql::query_as(
        "SELECT restricted, production FROM environments WHERE id = $1 AND project_id = $2",
    )
    .bind(environment_id)
    .bind(project_id)
    .fetch_optional(&mut *c)
    .await?
    .ok_or_else(ApiError::not_found)?;
    if restricted {
        return Err(policy::grant_managers_only());
    }
    if production && policy::enabled(c, PolicyKey::ProtectProduction).await? {
        return Err(policy::production_managers_only());
    }
    // You can only give what you may use yourself: a role that reads values, or the environment given to you.
    let uses = reach
        .scope
        .role_on(project_id)
        .is_some_and(|r| r >= ProjectRole::Developer)
        || reach
            .granted_environment(project_id, environment_id)
            .is_some();
    if !uses {
        return Err(ApiError::forbidden());
    }
    Ok(false)
}

#[utoipa::path(
    post,
    path = "/v1/grants",
    operation_id = "give_grants",
    tag = "grants",
    summary = "Give users and agents keys, whole environments or whole projects, in one call",
    description = "Each user and agent gets each target. A whole environment or project includes secrets added later (for a project, environments too). All or nothing: if one grant is refused, nothing is given. Each grant is its own ledger event. An agent that already holds relay use of a key is left as it is (`unchanged`); a user's grant or an agent's environment or project grant given again is replaced. What the caller may use only because it was given to them, they give an agent identity for as long as they have it: the grant stops working when their own access ends. It never replaces an environment or project grant that lasts (`unchanged`).",
    request_body = NewGrants,
    responses(
        (status = 201, description = "Given", body = GivenGrants, headers(("Location" = String, description = "The Grants list"))),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn give(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewGrants>,
) -> Result<Response, ApiError> {
    check_input(&input)?;
    let mut seen_users = BTreeSet::new();
    let user_ids: Vec<String> = input
        .users
        .iter()
        .filter(|u| seen_users.insert(u.as_str()))
        .cloned()
        .collect();
    let agent_ids = dedupe(&input.agents);
    let mut seen = BTreeSet::new();
    let targets: Vec<Target> = input
        .targets
        .iter()
        .map(|t| Target {
            project_id: t.project_id,
            environment_id: t.environment_id,
            secret_id: t.secret_id,
        })
        .filter(|t| seen.insert((t.project_id, t.environment_id, t.secret_id)))
        .collect();
    let access = state.access(org);
    let source = state.project_access();
    let given = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let users = PublicKind::User
                    .resolve_all(c, &user_ids, "`users` must be members of the workspace")
                    .await?;
                let reach = access.reach(c).await?;
                let caller = access.caller();
                // Every target must exist and be in a project the caller opens (the reach read above).
                let opened: BTreeSet<Uuid> = targets.iter().map(|t| t.project_id).collect();
                for p in &opened {
                    reach.require_open(*p)?;
                }
                if !access_grants::targets_exist(c, &targets).await? {
                    return Err(ApiError::not_found());
                }
                let mut out = GivenGrants {
                    access_grants: Vec::new(),
                    agent_grants: Vec::new(),
                    scope_grants: Vec::new(),
                    unchanged: 0,
                };

                if !users.is_empty() {
                    for p in &opened {
                        if !policy::manages_production(&caller, &reach.scope, *p) {
                            return Err(policy::grant_managers_only());
                        }
                    }
                    for u in &users {
                        for t in &targets {
                            let g = access_grants::give_member(
                                c,
                                &org,
                                *u,
                                t,
                                input.can_write,
                                input.expires_at,
                                &input.reason,
                            )
                            .await?;
                            out.access_grants.push(g);
                        }
                    }
                }

                if !agent_ids.is_empty() {
                    // Each target is checked once, whoever it goes to.
                    let mut keys_ok = BTreeSet::new();
                    let mut scopes: BTreeMap<(Uuid, Option<Uuid>), bool> = BTreeMap::new();
                    for t in &targets {
                        match t.secret_id {
                            Some(s) => {
                                if keys_ok.insert(s) {
                                    agents::check_give_secret(c, &reach, &caller, s).await?;
                                }
                            }
                            None => {
                                let key = (t.project_id, t.environment_id);
                                if let std::collections::btree_map::Entry::Vacant(e) =
                                    scopes.entry(key)
                                {
                                    let restricted = check_give_scope(
                                        c,
                                        &reach,
                                        &caller,
                                        t.project_id,
                                        t.environment_id,
                                    )
                                    .await?;
                                    e.insert(restricted);
                                }
                            }
                        }
                    }
                    // The targets the giver has only because they were given them.
                    let mut passed_on = BTreeSet::new();
                    for t in &targets {
                        let given = t.secret_id.map_or(
                            policy::Given::Environment(t.project_id),
                            policy::Given::Key,
                        );
                        if policy::rests_on_a_grant(c, &caller, &reach, given).await? {
                            passed_on.insert((t.project_id, t.environment_id, t.secret_id));
                        }
                    }
                    for a in &agent_ids {
                        let people = agent_rights::agent_people(c, *a)
                            .await?
                            .ok_or_else(ApiError::not_found)?;
                        agent_rights::may_grant_to(&org, &people)?;
                        if people.person.is_some() && !scopes.is_empty() {
                            return Err(ApiError::validation(
                                "an agent a user connected follows that user's access: give the user the \
                                 environment or project instead",
                            ));
                        }
                        let identity = org.user.is_some() && people.person.is_none();
                        if identity {
                            policy::revoke_ended_with_giver(c, &source, org.org_id, *a).await?;
                        }
                        let default_expiry = input.expires_at.is_none()
                            && agents::agent_identity_expiry_applies(c, *a).await?;
                        for t in &targets {
                            let ends_with_giver = identity && passed_on
                                .contains(&(t.project_id, t.environment_id, t.secret_id));
                            match t.secret_id {
                                Some(s) => match give_agent_key(
                                    c,
                                    &org,
                                    *a,
                                    s,
                                    input.expires_at,
                                    default_expiry,
                                    Giver {
                                        manages: policy::manages_production(&caller, &reach.scope, t.project_id),
                                        ends_with_giver,
                                    },
                                )
                                .await?
                                {
                                    Some(g) => out.agent_grants.push(g),
                                    None => out.unchanged += 1,
                                },
                                None => {
                                    let restricted = scopes[&(t.project_id, t.environment_id)];
                                    match give_agent_scope(
                                        c,
                                        &org,
                                        *a,
                                        t,
                                        restricted,
                                        input.expires_at,
                                        default_expiry,
                                        &input.reason,
                                        ends_with_giver,
                                    )
                                    .await?
                                    {
                                        Some(g) => out.scope_grants.push(g),
                                        None => out.unchanged += 1,
                                    }
                                }
                            }
                        }
                    }
                }
                Ok::<_, ApiError>(out)
            })
        })
        .await?;
    tracing::info!(
        users = given.access_grants.len(),
        agent_grants = given.agent_grants.len(),
        agent_scopes = given.scope_grants.len(),
        unchanged = given.unchanged,
        "grants given"
    );
    Ok(created("/v1/access-grants".to_owned(), given))
}

/// What whoever gives a key to an agent has over it themselves.
struct Giver {
    /// They manage the project's production access.
    manages: bool,
    /// They only hold a grant of it, so what they give ends with it.
    ends_with_giver: bool,
}

/// Relay use of one key for an agent, `None` when it already holds it.
async fn give_agent_key(
    c: &mut PgConnection,
    org: &OrgBinding,
    agent_id: Uuid,
    secret_id: Uuid,
    expires_at: Option<OffsetDateTime>,
    default_expiry: bool,
    giver: Giver,
) -> Result<Option<AgentGrant>, ApiError> {
    let Giver {
        manages: giver_manages,
        ends_with_giver,
    } = giver;
    let row = sql::query(concat!(
        "WITH g AS (INSERT INTO agent_grants (org_id, agent_id, project_id, environment_id, secret_id, mode, \
           expires_at, created_by, ends_with_giver, created_by_account) \
         SELECT $1, $2, k.project_id, k.environment_id, k.id, 'relay', \
           COALESCE($4, CASE WHEN $5 THEN now() + $6::interval END), $7, $8, $9 FROM secrets k WHERE k.id = $3 \
         ON CONFLICT ON CONSTRAINT agent_grants_target_key DO NOTHING RETURNING *) \
         SELECT ",
        agents::grant_cols!(),
        " FROM g JOIN secrets s ON s.org_id = g.org_id AND s.id = g.secret_id"
    ))
    .bind(org.org_id)
    .bind(agent_id)
    .bind(secret_id)
    .bind(expires_at)
    .bind(default_expiry)
    .bind(policy::SERVICE_GRANT_LIFETIME)
    .bind(org.user)
    .bind(ends_with_giver)
    .bind(org.held.service_account())
    .fetch_optional(&mut *c)
    .await?;
    let Some(row) = row else {
        // Already held. A manager giving it again takes it over, so a later production tag does not end a grant
        // a manager gave (`policy::revoke_unmanaged_production_grants`). So does anyone who gives it by their role
        // when it would have ended with the access of whoever gave it before.
        if (org.user.is_some() || org.held.service_account().is_some()) && !ends_with_giver {
            sql::query(
                "UPDATE agent_grants SET created_by = $4, created_by_account = $6, ends_with_giver = false \
                 WHERE org_id = $1 AND agent_id = $2 AND secret_id = $3 AND mode = 'relay' AND request_id IS NULL \
                 AND (ends_with_giver OR ($5 AND (created_by, created_by_account) IS DISTINCT FROM ($4, $6)))",
            )
            .bind(org.org_id)
            .bind(agent_id)
            .bind(secret_id)
            .bind(org.user)
            .bind(giver_manages)
            .bind(org.held.service_account())
            .execute(&mut *c)
            .await?;
        }
        return Ok(None);
    };
    let grant = agents::grant_from_row(&row)?;
    let event = audit::grant_created(
        org.actor(),
        grant.id,
        agent_id,
        secret_id,
        grant.mode.audit_code(),
        grant.expires_at,
    );
    audit::append(c, org.org_id, &event).await?;
    Ok(Some(grant))
}

/// An agent's grant on a whole environment or project (or that grant given again), recorded. `None` when the agent
/// already holds one that lasts and this one would end with its giver: the lasting one stays as it is.
#[allow(clippy::too_many_arguments)]
async fn give_agent_scope(
    c: &mut PgConnection,
    org: &OrgBinding,
    agent_id: Uuid,
    t: &Target,
    includes_restricted: bool,
    expires_at: Option<OffsetDateTime>,
    default_expiry: bool,
    reason: &str,
    ends_with_giver: bool,
) -> Result<Option<AgentScopeGrant>, ApiError> {
    let row = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
        "INSERT INTO agent_grants (public_id, org_id, agent_id, project_id, environment_id, mode, \
           includes_restricted, expires_at, reason, created_by, ends_with_giver, created_by_account) \
         VALUES (new_public_id('sgr'), $1, $2, $3, $4, 'relay', $5, \
           COALESCE($6, CASE WHEN $7 THEN now() + $8::interval END), $9, $10, $11, $12) \
         ON CONFLICT ON CONSTRAINT agent_grants_target_key \
         DO UPDATE SET includes_restricted = EXCLUDED.includes_restricted, \
           expires_at = EXCLUDED.expires_at, reason = EXCLUDED.reason, \
           created_by = EXCLUDED.created_by, created_by_account = EXCLUDED.created_by_account, created_at = now(), \
           ends_with_giver = EXCLUDED.ends_with_giver \
         WHERE agent_grants.ends_with_giver OR NOT EXCLUDED.ends_with_giver \
           OR agent_grants.expires_at <= now() \
         RETURNING {SCOPE_COLS}"
    )))
    .bind(org.org_id)
    .bind(agent_id)
    .bind(t.project_id)
    .bind(t.environment_id)
    .bind(includes_restricted)
    .bind(expires_at)
    .bind(default_expiry)
    .bind(policy::SERVICE_GRANT_LIFETIME)
    .bind(reason)
    .bind(org.user)
    .bind(ends_with_giver)
    .bind(org.held.service_account())
    .fetch_optional(&mut *c)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let g = scope_from_row(&row)?;
    let event = audit::scope_grant_created(
        org.actor(),
        g.id,
        agent_id,
        g.project_id,
        g.environment_id,
        g.expires_at,
    );
    audit::append(c, org.org_id, &event).await?;
    Ok(Some(g))
}

#[utoipa::path(
    get,
    path = "/v1/agent-scope-grants",
    operation_id = "list_agent_scope_grants",
    tag = "grants",
    summary = "Whole environments and projects given to agents (expired ones included)",
    description = "Only grants in projects the caller may open.",
    params(ScopeGrantFilter),
    responses(
        (status = 200, description = "OK", body = AgentScopeGrantList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_scopes(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(filter): ApiQuery<ScopeGrantFilter>,
) -> Result<Json<AgentScopeGrantList>, ApiError> {
    let access = state.access(org);
    let source = state.project_access();
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let visible =
                    agent_rights::visible_projects(c, &org, &access, Permission::AgentsView)
                        .await?;
                let ended = policy::ended_with_giver(
                    c,
                    &source,
                    org.org_id,
                    policy::Passed {
                        agents: filter.agent_id.as_ref().map(std::slice::from_ref),
                        keys: Some(&[]),
                    },
                )
                .await?;
                let rows = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
                    "SELECT {SCOPE_COLS} FROM agent_grants \
                     WHERE secret_id IS NULL AND id <> ALL($3) AND ($1::uuid IS NULL OR agent_id = $1) \
                     AND ($2::uuid[] IS NULL OR project_id = ANY($2)) ORDER BY id"
                )))
                .bind(filter.agent_id)
                .bind(visible)
                .bind(ended)
                .fetch_all(c)
                .await?;
                rows.iter()
                    .map(scope_from_row)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(ApiError::from)
            })
        })
        .await?;
    Ok(Json(AgentScopeGrantList { items }))
}

#[utoipa::path(
    delete,
    path = "/v1/agent-scope-grants/{grant_id}",
    operation_id = "revoke_agent_scope_grant",
    tag = "grants",
    summary = "Revoke an agent's grant on a whole environment or project",
    description = "Workspace owners and admins, the project's admins, the agent's own people and its giver. The gateway caches grants for at most 10 seconds.",
    params(("grant_id" = Uuid, Path, description = "Grant id")),
    responses(
        (status = 204, description = "Revoked"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn revoke_scope(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(grant_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let access = state.access(org);
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let (agent_id, project_id, created_by): (Uuid, Uuid, Option<Uuid>) = sql::query_as(
                    "SELECT agent_id, project_id, created_by FROM agent_grants \
                     WHERE id = $1 AND secret_id IS NULL",
                )
                .bind(grant_id)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                if !org.has(Permission::AgentsStop) {
                    let reach = access.require_open(c, project_id).await?;
                    let manages =
                        policy::manages_production(&access.caller(), &reach.scope, project_id);
                    let giver = org.user.is_some() && created_by == org.user;
                    let own = agent_rights::agent_people(c, agent_id)
                        .await?
                        .is_some_and(|p| agent_rights::owns(&org, &p));
                    if !manages && !giver && !own {
                        return Err(org.refused(Permission::AgentsStop, ApiError::forbidden()));
                    }
                }
                let n = sql::query("DELETE FROM agent_grants WHERE id = $1 AND secret_id IS NULL")
                    .bind(grant_id)
                    .execute(&mut *c)
                    .await?
                    .rows_affected();
                let status = deleted_or_404(n)?;
                audit::append(
                    c,
                    org.org_id,
                    &audit::grant_revoked(org.actor(), grant_id, agent_id),
                )
                .await?;
                Ok::<_, ApiError>(status)
            })
        })
        .await
}
