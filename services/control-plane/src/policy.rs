//! Default policies inside grants (owner decisions GP-1 to GP-7, 2026-12-05; design
//! `locksmith-roadmap/docs/design/groups-and-grant-policies.md`).
//!
//! A policy is a built-in rule with a stable key. Every policy ships on; a workspace owner can
//! turn one off for the workspace (`policy_settings`). The answers here are the one place the API
//! decides them, for people, their agents and agent identities alike:
//!
//! * `protect_production`: people and their agents do not use or write secrets in
//!   production-tagged environments. The workspace's owners and admins and the project's admins
//!   are exempt; anyone else needs production access on the project (`production_access`), given
//!   by one of them, to them or to one of their groups. A person's access applies to all of that
//!   person's agents.
//! * `agent_identity_grants_expire`: a grant to an agent identity that names no expiry expires after six
//!   months.
//!
//! Locked rules are not policies and cannot be turned off: agents never receive values, an agent
//! never reaches more than its person, and nothing here ever blocks unlock or export.

use std::collections::BTreeMap;
use std::sync::Arc;

use ls_audit::{Actor, Code};
use serde::{Deserialize, Serialize};
use sqlx_postgres::PgConnection;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::audit;
use crate::auth::OrgRole;
use crate::authz::Permission;
use crate::authz::roles::Held;
use crate::db::sql;
use crate::problem::{ApiError, Kind};
use crate::project_access::{
    Access, Caller, ProjectAccessSource, ProjectRole, ProjectScope, Reach,
};

/// Who the ledger names for a grant the policies added or removed.
pub const POLICY_ACTOR: Actor = Actor::Service(Code::new("policy"));

/// How long an agent identity's grant lasts when it names no expiry (GP-7).
pub const SERVICE_GRANT_LIFETIME: &str = "6 months";

/// A built-in policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PolicyKey {
    ProtectProduction,
    AgentIdentityGrantsExpire,
}

impl PolicyKey {
    pub const ALL: [PolicyKey; 2] = [
        PolicyKey::ProtectProduction,
        PolicyKey::AgentIdentityGrantsExpire,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            PolicyKey::ProtectProduction => "protect_production",
            PolicyKey::AgentIdentityGrantsExpire => "agent_identity_grants_expire",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// The key as a ledger code.
    pub fn code(self) -> Code {
        match self {
            PolicyKey::ProtectProduction => Code::new("protect_production"),
            PolicyKey::AgentIdentityGrantsExpire => Code::new("agent_identity_grants_expire"),
        }
    }
}

/// Whether the bound workspace has `key` on: its own choice, else the built-in default (on).
pub async fn enabled(c: &mut PgConnection, key: PolicyKey) -> Result<bool, ApiError> {
    let set: Option<bool> =
        sql::query_scalar("SELECT enabled FROM policy_settings WHERE policy_key = $1")
            .bind(key.as_str())
            .fetch_optional(c)
            .await?;
    Ok(set.unwrap_or(true))
}

/// The bound workspace's state of every policy, in [`PolicyKey::ALL`] order.
pub async fn all(c: &mut PgConnection) -> Result<Vec<(PolicyKey, bool)>, ApiError> {
    let rows: Vec<(String, bool)> =
        sql::query_as("SELECT policy_key, enabled FROM policy_settings")
            .fetch_all(c)
            .await?;
    let set: BTreeMap<String, bool> = rows.into_iter().collect();
    Ok(PolicyKey::ALL
        .into_iter()
        .map(|k| (k, set.get(k.as_str()).copied().unwrap_or(true)))
        .collect())
}

/// Who manages production on a project and is exempt from `protect_production` (GP-1, GP-2): a
/// workspace owner or admin, the project's admin by a role
/// given on that project (directly or through a group), and the dev org header (no person). A
/// role every member holds on every project (the open build's) does not count: there,
/// production is the workspace owners' and admins'.
pub fn manages_production(caller: &Caller, scope: &ProjectScope, project_id: Uuid) -> bool {
    caller.has(Permission::ProjectsAll)
        || (caller.user.is_some() && scope.projects.get(&project_id) == Some(&ProjectRole::Admin))
}

/// `404` unless the caller may open the project; `refuse(scope)` unless they manage it
/// ([`manages_production`]: workspace owners and admins, the project's admins). Returns their reach.
pub async fn require_project_manager(
    c: &mut PgConnection,
    access: &Access,
    project_id: Uuid,
    refuse: impl FnOnce(&ProjectScope) -> ApiError,
) -> Result<Reach, ApiError> {
    let reach = access.require_open(c, project_id).await?;
    if !manages_production(&access.caller(), &reach.scope, project_id) {
        return Err(refuse(&reach.scope));
    }
    Ok(reach)
}

/// The refusal for one who does not manage the project ([`manages_production`]), naming the role
/// that does. Where the caller's project role comes from the whole workspace (the open build, where
/// every member is an admin of every project by default), a project admin role of their own would
/// not help, so it names only the workspace's owners and admins.
pub fn not_a_project_manager(scope: &ProjectScope, project_id: Uuid, what: &str) -> ApiError {
    let detail = if scope.projects.contains_key(&project_id) {
        format!("Only workspace owners and admins, or this project's admins, {what}.")
    } else {
        format!("Only workspace owners and admins {what}.")
    };
    ApiError::new(crate::problem::Kind::PolicyDenied, detail)
}

/// Whether the caller may use and write production secrets of the project: they manage it,
/// the workspace turned `protect_production` off, or they hold unexpired production access on
/// the project, themselves or through one of their groups.
pub async fn reaches_production(
    c: &mut PgConnection,
    caller: &Caller,
    scope: &ProjectScope,
    project_id: Uuid,
) -> Result<bool, ApiError> {
    if manages_production(caller, scope, project_id) {
        return Ok(true);
    }
    if !enabled(c, PolicyKey::ProtectProduction).await? {
        return Ok(true);
    }
    let Some(user) = caller.user else {
        return Ok(false);
    };
    let given: bool = sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM production_access \
         WHERE project_id = $1 AND (expires_at IS NULL OR expires_at > now()) \
         AND (user_id = $2 OR group_id IN (SELECT group_id FROM group_members WHERE user_id = $2)))",
    )
    .bind(project_id)
    .bind(user)
    .fetch_one(c)
    .await?;
    Ok(given)
}

/// The refusal for a production write or grant (`403 policy-denied`).
pub fn production_protected() -> ApiError {
    ApiError::new(
        Kind::PolicyDenied,
        "This is a production environment. The workspace owner or the project's admin can give \
         you production access (policy protect_production).",
    )
}

/// `403` for a production tag change by someone who does not manage production on the project.
pub fn production_tag_managers_only() -> ApiError {
    ApiError::new(
        Kind::PolicyDenied,
        "Only a workspace owner or admin, or the project's admin, can tag, untag, rename or delete a \
         production environment.",
    )
}

/// The refusal for giving production access, or a production grant, without managing it.
pub fn production_managers_only() -> ApiError {
    ApiError::new(
        Kind::PolicyDenied,
        "Only the workspace owner or the project's admin gives production access (policy \
         protect_production).",
    )
}

/// Whether an environment of the project is tagged production. `false` for one that does not
/// exist (the route answers `404` for it on its own).
pub async fn is_production(
    c: &mut PgConnection,
    project_id: Uuid,
    environment_id: Uuid,
) -> Result<bool, ApiError> {
    let production: Option<bool> =
        sql::query_scalar("SELECT production FROM environments WHERE id = $1 AND project_id = $2")
            .bind(environment_id)
            .bind(project_id)
            .fetch_optional(c)
            .await?;
    Ok(production.unwrap_or(false))
}

/// The refusal for using or writing a restricted secret (`403 policy-denied`, PK-3).
pub fn restricted() -> ApiError {
    ApiError::new(
        Kind::PolicyDenied,
        "This secret is restricted. The workspace owner or the project's admin can give you \
         access to it on the Grants page.",
    )
}

/// The refusal for giving a person or a group a key, or an agent a restricted key, without
/// managing the project (PK-6).
pub fn grant_managers_only() -> ApiError {
    ApiError::new(
        Kind::PolicyDenied,
        "Only the workspace owner or the project's admin gives this access.",
    )
}

/// What the access rules need to know about one secret.
#[derive(Debug, Clone, Copy)]
pub struct SecretFacts {
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub secret_id: Uuid,
    /// The secret or its environment is restricted (PK-3).
    pub restricted: bool,
    /// Its environment is tagged production.
    pub production: bool,
}

/// The facts of a secret of the project and environment, `None` when there is no such secret.
pub async fn secret_facts(
    c: &mut PgConnection,
    project_id: Uuid,
    environment_id: Uuid,
    secret_id: Uuid,
) -> Result<Option<SecretFacts>, ApiError> {
    let row: Option<(bool, bool)> = sql::query_as(
        "SELECT s.restricted OR e.restricted, e.production FROM secrets s \
         JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
         WHERE s.id = $1 AND s.project_id = $2 AND s.environment_id = $3",
    )
    .bind(secret_id)
    .bind(project_id)
    .bind(environment_id)
    .fetch_optional(c)
    .await?;
    Ok(row.map(|(restricted, production)| SecretFacts {
        project_id,
        environment_id,
        secret_id,
        restricted,
        production,
    }))
}

/// Whether the caller sees the secret's name: any role on its project, or a grant on it.
pub fn may_see(reach: &Reach, f: &SecretFacts) -> bool {
    reach.scope.role_on(f.project_id).is_some()
        || reach
            .granted(f.project_id, f.environment_id, f.secret_id)
            .is_some()
}

/// Whether the caller (and so every agent that follows them) may use the secret: they hold a
/// grant on it; or their role reads values (`developer` and up), they manage the project or the
/// secret is not restricted, and they reach production when it is in production. `production`
/// caches [`reaches_production`] per project.
pub async fn may_use(
    c: &mut PgConnection,
    caller: &Caller,
    reach: &Reach,
    f: &SecretFacts,
    production: &mut BTreeMap<Uuid, bool>,
) -> Result<bool, ApiError> {
    if reach
        .granted(f.project_id, f.environment_id, f.secret_id)
        .is_some()
    {
        return Ok(true);
    }
    if !reach
        .scope
        .role_on(f.project_id)
        .is_some_and(|role| role >= ProjectRole::Developer)
    {
        return Ok(false);
    }
    if f.restricted && !manages_production(caller, &reach.scope, f.project_id) {
        return Ok(false);
    }
    if !f.production {
        return Ok(true);
    }
    if let Some(r) = production.get(&f.project_id) {
        return Ok(*r);
    }
    let r = reaches_production(c, caller, &reach.scope, f.project_id).await?;
    production.insert(f.project_id, r);
    Ok(r)
}

/// Whether the caller may write the secret (a new version, its name), else the refusal: `404`
/// when they do not see it; `403` when their role is below `developer` and no grant writes it;
/// `403 policy-denied` when it is restricted or in production and they do not reach it. A grant
/// with `can_write` always may.
pub async fn check_write(
    c: &mut PgConnection,
    caller: &Caller,
    reach: &Reach,
    f: &SecretFacts,
) -> Result<(), ApiError> {
    if !may_see(reach, f) {
        return Err(ApiError::not_found());
    }
    if reach.granted(f.project_id, f.environment_id, f.secret_id) == Some(true) {
        return Ok(());
    }
    if !reach
        .scope
        .role_on(f.project_id)
        .is_some_and(|role| role >= ProjectRole::Developer)
    {
        return Err(ApiError::forbidden());
    }
    if f.restricted && !manages_production(caller, &reach.scope, f.project_id) {
        return Err(restricted());
    }
    if f.production && !reaches_production(c, caller, &reach.scope, f.project_id).await? {
        return Err(production_protected());
    }
    Ok(())
}

/// Whether the caller may write in the environment (add a secret), else the refusal, by the
/// rules of [`check_write`] at environment level: a grant on the whole environment that writes
/// counts; with `any_secret`, so does a grant that writes one secret of it (fetching the
/// environment's seal key to seal that secret's value).
pub async fn check_environment_write(
    c: &mut PgConnection,
    caller: &Caller,
    reach: &Reach,
    project_id: Uuid,
    environment_id: Uuid,
    any_secret: bool,
) -> Result<(), ApiError> {
    let env: Option<(bool, bool)> = sql::query_as(
        "SELECT restricted, production FROM environments WHERE id = $1 AND project_id = $2",
    )
    .bind(environment_id)
    .bind(project_id)
    .fetch_optional(&mut *c)
    .await?;
    let role = reach.scope.role_on(project_id);
    let granted = if any_secret {
        reach.granted_in(project_id, environment_id)
    } else {
        reach.granted_environment(project_id, environment_id)
    };
    let Some((restricted_env, production)) = env else {
        return Err(ApiError::not_found());
    };
    if role.is_none() && reach.granted_in(project_id, environment_id).is_none() {
        return Err(ApiError::not_found());
    }
    if granted == Some(true) {
        return Ok(());
    }
    if !role.is_some_and(|r| r >= ProjectRole::Developer) {
        return Err(ApiError::forbidden());
    }
    if restricted_env && !manages_production(caller, &reach.scope, project_id) {
        return Err(restricted());
    }
    if production && !reaches_production(c, caller, &reach.scope, project_id).await? {
        return Err(production_protected());
    }
    Ok(())
}

/// The enabled secrets a caller may use themselves ([`may_use`]): by role (`developer` or
/// `admin`; a viewer sees names only) less restricted secrets and production they do not reach,
/// plus every secret granted to them or their groups. A person's agent never gets more than this.
pub async fn usable_secrets(c: &mut PgConnection, access: &Access) -> Result<Vec<Uuid>, ApiError> {
    usable_among(c, access, None).await
}

/// [`usable_secrets`], looking only at the secrets of `among` (`None`: every one of the workspace).
async fn usable_among(
    c: &mut PgConnection,
    access: &Access,
    among: Option<&[Uuid]>,
) -> Result<Vec<Uuid>, ApiError> {
    macro_rules! enabled {
        ($among:literal) => {
            concat!(
                "SELECT s.id, s.project_id, s.environment_id, s.restricted OR e.restricted, e.production \
                 FROM secrets s JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
                 WHERE s.disabled_at IS NULL",
                $among,
                " ORDER BY s.id"
            )
        };
    }
    let reach = access.reach(c).await?;
    let caller = access.caller();
    let query = match among {
        None => sql::query_as(enabled!("")),
        Some(ids) => sql::query_as(enabled!(" AND s.id = ANY($1)")).bind(ids),
    };
    let rows: Vec<(Uuid, Uuid, Uuid, bool, bool)> = query.fetch_all(&mut *c).await?;
    let mut production: BTreeMap<Uuid, bool> = BTreeMap::new();
    let mut usable = Vec::with_capacity(rows.len());
    for (secret_id, project_id, environment_id, restricted, in_production) in rows {
        let f = SecretFacts {
            project_id,
            environment_id,
            secret_id,
            restricted,
            production: in_production,
        };
        if may_use(c, &caller, &reach, &f, &mut production).await? {
            usable.push(secret_id);
        }
    }
    Ok(usable)
}

/// The person behind an agent and whether the agent follows that person's access: `None` for a
/// agent identity (enrolled, not connected by a person).
pub async fn agent_person(
    c: &mut PgConnection,
    agent_id: Uuid,
) -> Result<Option<(Uuid, bool)>, ApiError> {
    let row: Option<(Option<Uuid>, bool)> = sql::query_as(
        "SELECT a.owner_user_id, coalesce(p.follows_person, true) \
         FROM agents a LEFT JOIN agent_profiles p ON p.org_id = a.org_id AND p.agent_id = a.id \
         WHERE a.id = $1",
    )
    .bind(agent_id)
    .fetch_optional(c)
    .await?;
    Ok(row.and_then(|(person, follows)| person.map(|p| (p, follows))))
}

/// A person as a caller in the bound workspace: their membership role. `None` when they are no longer in it (every
/// workspace has its owner as a member).
pub async fn person_caller(
    c: &mut PgConnection,
    org_id: Uuid,
    user: Uuid,
) -> Result<Option<Caller>, ApiError> {
    let role: Option<String> = sql::query_scalar("SELECT role FROM memberships WHERE user_id = $1")
        .bind(user)
        .fetch_optional(&mut *c)
        .await?;
    if let Some(role) = role {
        return Ok(Some(Caller {
            org_id,
            user: Some(user),
            org_role: OrgRole::parse(&role),
            dev: false,
            held: Held::NONE,
        }));
    }
    Ok(None)
}

/// What a user's agent may reach now (GP-2, agent data model v2 DM-3): `None` for an agent identity, whose own grants
/// decide. For a user's agent, the secrets its user may use now (none once the user has left) and whether it follows
/// its user: an agent that follows gets relay use of every one of them, computed when it is read and never copied; an
/// agent narrowed to some keys keeps only its own grants, and those too only while its user may use them.
pub async fn person_reach(
    c: &mut PgConnection,
    source: Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    agent_id: Uuid,
) -> Result<Option<(Vec<Uuid>, bool)>, ApiError> {
    person_reach_among(c, source, org_id, agent_id, None).await
}

/// [`person_reach`], looking only at the secrets of `among` (`None`: every one of the workspace).
pub(crate) async fn person_reach_among(
    c: &mut PgConnection,
    source: Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    agent_id: Uuid,
    among: Option<&[Uuid]>,
) -> Result<Option<(Vec<Uuid>, bool)>, ApiError> {
    let Some((user, follows)) = agent_person(c, agent_id).await? else {
        return Ok(None);
    };
    let reach = match person_caller(c, org_id, user).await? {
        Some(caller) => usable_among(c, &Access::for_caller(source, caller), among).await?,
        None => Vec::new(),
    };
    Ok(Some((reach, follows)))
}

/// The id of the relay use of `secret_id` a user's agent that follows its user gets from its user's access. It is no
/// row of its own, so it is named by the key itself: the console shows it and revokes it by the key's id.
pub fn computed_grant_id(_agent_id: Uuid, secret_id: Uuid) -> Uuid {
    secret_id
}

/// Narrow a user's agent that follows its user to its own grants: it gets a relay grant of its own for every secret
/// its user may use now except `except`, and stops following. Run when one of its grants is revoked, so it keeps the
/// rest instead of getting that one back (also when `except` is a key its user can no longer use: the rest still
/// becomes its own). A key it already holds a relay grant on, even one that has ended, keeps that grant. Each grant
/// made is a ledger event by the `policy` service. Answers whether it was narrowed: `false` for an agent that does
/// not follow its user (everything is left as it was).
pub async fn narrow_to_own_grants(
    c: &mut PgConnection,
    source: Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    agent_id: Uuid,
    except: Option<Uuid>,
) -> Result<bool, ApiError> {
    let Some((reach, true)) = person_reach(c, source, org_id, agent_id).await? else {
        return Ok(false);
    };
    let added: Vec<(Uuid, Uuid)> = sql::query_as(
        "INSERT INTO agent_grants (org_id, agent_id, project_id, environment_id, secret_id, mode) \
         SELECT $1, $2, s.project_id, s.environment_id, s.id, 'relay' FROM secrets s \
         WHERE s.id = ANY($3) AND s.id IS DISTINCT FROM $4 \
         ON CONFLICT ON CONSTRAINT agent_grants_target_key DO NOTHING \
         RETURNING id, secret_id",
    )
    .bind(org_id)
    .bind(agent_id)
    .bind(&reach)
    .bind(except)
    .fetch_all(&mut *c)
    .await?;
    for (grant_id, secret_id) in added {
        let event = audit::grant_created(
            POLICY_ACTOR,
            grant_id,
            agent_id,
            secret_id,
            crate::api::agents::GrantMode::Relay.audit_code(),
            None,
        );
        audit::append(c, org_id, &event).await?;
    }
    sql::query(
        "INSERT INTO agent_profiles (org_id, agent_id, follows_person) VALUES ($1, $2, false) \
         ON CONFLICT (org_id, agent_id) DO UPDATE SET follows_person = false",
    )
    .bind(org_id)
    .bind(agent_id)
    .execute(&mut *c)
    .await?;
    Ok(true)
}

/// What someone gives an agent.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Given {
    /// One key, by its id.
    Key(Uuid),
    /// A whole environment (or the whole project), by the project's id.
    Environment(Uuid),
}

/// Whether `caller` may use the target only through a grant given to them, not by their role on its project: what
/// they give an agent identity then ends with their own access (`agent_grants.ends_with_giver`, migration 0162).
pub(crate) async fn rests_on_a_grant(
    c: &mut PgConnection,
    caller: &Caller,
    reach: &Reach,
    given: Given,
) -> Result<bool, ApiError> {
    let by_role = Reach {
        scope: reach.scope.clone(),
        grants: Vec::new(),
    };
    match given {
        Given::Key(id) => match key_facts(c, id).await? {
            Some(f) => Ok(!may_use(c, caller, &by_role, &f, &mut BTreeMap::new()).await?),
            None => Ok(false),
        },
        Given::Environment(project_id) => Ok(!reads_by_role(&by_role, project_id)),
    }
}

/// [`secret_facts`] of a key named by its id alone.
async fn key_facts(c: &mut PgConnection, secret_id: Uuid) -> Result<Option<SecretFacts>, ApiError> {
    let at: Option<(Uuid, Uuid)> =
        sql::query_as("SELECT project_id, environment_id FROM secrets WHERE id = $1")
            .bind(secret_id)
            .fetch_optional(&mut *c)
            .await?;
    match at {
        Some((project_id, environment_id)) => {
            secret_facts(c, project_id, environment_id, secret_id).await
        }
        None => Ok(None),
    }
}

fn reads_by_role(reach: &Reach, project_id: Uuid) -> bool {
    reach
        .scope
        .role_on(project_id)
        .is_some_and(|r| r >= ProjectRole::Developer)
}

/// Which grants [`ended_with_giver`] looks at. Whole environments and projects are always looked at: there are few.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Passed<'a> {
    /// Of these agents (`None`: of every agent identity).
    pub agents: Option<&'a [Uuid]>,
    /// Of the grants on one key, those on these keys (`None`: on any key).
    pub keys: Option<&'a [Uuid]>,
}

/// The grants of agent identities that do not work now because their giver lost the access they gave on: rows with
/// `ends_with_giver` whose giver may no longer use the key (or environment), or has left. One statement for the
/// grants and their keys, then a few for each giver.
pub(crate) async fn ended_with_giver(
    c: &mut PgConnection,
    source: &Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    of: Passed<'_>,
) -> Result<Vec<Uuid>, ApiError> {
    type Row = (
        Uuid,
        Option<Uuid>,
        Uuid,
        Option<Uuid>,
        Option<Uuid>,
        Option<bool>,
        Option<bool>,
    );
    let rows: Vec<Row> = sql::query_as(
        "SELECT g.id, g.created_by, g.project_id, g.environment_id, g.secret_id, s.restricted OR e.restricted, \
           e.production FROM agent_grants g \
         JOIN agents a ON a.org_id = g.org_id AND a.id = g.agent_id \
         LEFT JOIN secrets s ON s.org_id = g.org_id AND s.id = g.secret_id \
         LEFT JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
         WHERE g.ends_with_giver AND a.owner_user_id IS NULL AND ($1::uuid[] IS NULL OR g.agent_id = ANY($1)) \
           AND ($2::uuid[] IS NULL OR g.secret_id IS NULL OR g.secret_id = ANY($2))",
    )
    .bind(of.agents)
    .bind(of.keys)
    .fetch_all(&mut *c)
    .await?;
    let mut givers: BTreeMap<Uuid, Option<Giver>> = BTreeMap::new();
    let mut ended = Vec::new();
    for (id, giver, project_id, environment_id, secret_id, restricted, production) in rows {
        let Some(giver) = giver else {
            ended.push(id);
            continue;
        };
        if let std::collections::btree_map::Entry::Vacant(e) = givers.entry(giver) {
            e.insert(match person_caller(c, org_id, giver).await? {
                Some(caller) => Some(Giver {
                    caller,
                    reach: Access::for_caller(source.clone(), caller).reach(c).await?,
                    production: BTreeMap::new(),
                }),
                None => None,
            });
        }
        let holds = match (givers.get_mut(&giver), secret_id, environment_id) {
            (Some(Some(g)), Some(secret_id), Some(environment_id)) => {
                let f = SecretFacts {
                    project_id,
                    environment_id,
                    secret_id,
                    // A key that is gone took its grants with it; should one be left, it is treated as the strictest.
                    restricted: restricted.unwrap_or(true),
                    production: production.unwrap_or(true),
                };
                may_use(c, &g.caller, &g.reach, &f, &mut g.production).await?
            }
            (Some(Some(g)), None, Some(env)) => {
                reads_by_role(&g.reach, project_id)
                    || g.reach.granted_environment(project_id, env).is_some()
            }
            (Some(Some(g)), None, None) => reads_by_role(&g.reach, project_id),
            _ => false,
        };
        if !holds {
            ended.push(id);
        }
    }
    Ok(ended)
}

/// Someone who gave access on, as they are now.
struct Giver {
    caller: Caller,
    reach: Reach,
    /// Whether they reach production, per project ([`may_use`]).
    production: BTreeMap<Uuid, bool>,
}

/// Take away for good what [`ended_with_giver`] names for one agent, before it is given access again: a grant that no
/// longer works must not stand in the way of one that does. Each is a ledger event by the `policy` service.
pub(crate) async fn revoke_ended_with_giver(
    c: &mut PgConnection,
    source: &Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    agent_id: Uuid,
) -> Result<(), ApiError> {
    let of = Passed {
        agents: Some(&[agent_id]),
        keys: None,
    };
    for grant_id in ended_with_giver(c, source, org_id, of).await? {
        sql::query("DELETE FROM agent_grants WHERE id = $1")
            .bind(grant_id)
            .execute(&mut *c)
            .await?;
        let event = audit::grant_revoked(POLICY_ACTOR, grant_id, agent_id);
        audit::append(c, org_id, &event).await?;
    }
    Ok(())
}

/// A grant's id, its agent and project, and the user or the service account that gave it.
type GivenGrant = (Uuid, Uuid, Uuid, Option<Uuid>, Option<Uuid>);

/// Revoke the agent grants into production that their giver could not give now (security review 2026-12-11, M1).
/// Someone who does not manage a project may give an agent identity keys, or a whole environment, that are not in
/// production; once the environment is tagged production, or `protect_production` is switched on, those grants would
/// keep relaying production values. Runs when either happens: `environment` names the newly tagged environment, or
/// `None` covers every production environment. Only while `protect_production` is on; a grant whose giver is unknown
/// (made by this policy service, or before givers were recorded with no person in the ledger) stays. A person's agent
/// is left to [`person_reach`]: it never reaches more than its person. Each revoke is a ledger event by the `policy` service. Answers how many were revoked.
///
/// The giver is judged by their role *now*, as the owner chose ("revoke grants from people who don't manage the
/// project now"): a grant a manager gave stays only while they still manage the project or are still in the
/// workspace. So re-tagging, or switching the policy off and on, also ends production grants from a removed or
/// demoted manager; a manager gives them again in one step. A service account is judged the same way, by the access it
/// has now: it must still manage agents and change production, and be neither paused nor deleted. Grants are never
/// revoked while the policy stays as it is.
pub async fn revoke_unmanaged_production_grants(
    c: &mut PgConnection,
    source: Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    environment: Option<Uuid>,
) -> Result<usize, ApiError> {
    if !enabled(c, PolicyKey::ProtectProduction).await? {
        return Ok(0);
    }
    // (grant, agent, project, the user or the service account that gave it) into production environments (a key there,
    // or a whole environment there), service agents only: an agent with no person, by the same rule as [`agent_person`], read here for every grant at once.
    let rows: Vec<GivenGrant> = sql::query_as(
        "SELECT g.id, g.agent_id, g.project_id, g.created_by, g.created_by_account FROM agent_grants g \
         JOIN environments e ON e.org_id = g.org_id AND e.id = g.environment_id \
         WHERE e.production AND ($1::uuid IS NULL OR e.id = $1) \
           AND (g.created_by IS NOT NULL OR g.created_by_account IS NOT NULL) \
           AND (SELECT a.owner_user_id FROM agents a WHERE a.id = g.agent_id) IS NULL",
    )
    .bind(environment)
    .fetch_all(&mut *c)
    .await?;
    let mut scopes: BTreeMap<_, Option<(Caller, ProjectScope)>> = BTreeMap::new();
    let mut revoked = 0;
    for (grant_id, agent_id, project_id, user, account) in rows {
        let giver = (user, account);
        if let std::collections::btree_map::Entry::Vacant(e) = scopes.entry(giver) {
            let caller = match giver {
                (Some(user), _) => person_caller(c, org_id, user).await?,
                (None, Some(account)) => crate::api_keys::account_caller(c, org_id, account)
                    .await?
                    .filter(|(access, _)| access.agents)
                    .map(|(_, caller)| caller),
                (None, None) => None,
            };
            let found = match caller {
                Some(caller) => {
                    let scope = Access::for_caller(source.clone(), caller).scope(c).await?;
                    Some((caller, scope))
                }
                None => None,
            };
            e.insert(found);
        }
        let manages = scopes[&giver]
            .as_ref()
            .is_some_and(|(caller, scope)| manages_production(caller, scope, project_id));
        if manages {
            continue;
        }
        sql::query("DELETE FROM agent_grants WHERE id = $1")
            .bind(grant_id)
            .execute(&mut *c)
            .await?;
        audit::append(
            c,
            org_id,
            &audit::grant_revoked(POLICY_ACTOR, grant_id, agent_id),
        )
        .await?;
        revoked += 1;
    }
    Ok(revoked)
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_refusal_names_project_admins_only_where_the_role_is_the_projects_own() {
        let p = Uuid::from_u128(7);
        let open = ProjectScope {
            everywhere: Some(ProjectRole::Admin),
            ..ProjectScope::default()
        };
        assert_eq!(
            not_a_project_manager(&open, p, "manage this project's keys").detail,
            Some("Only workspace owners and admins manage this project's keys.".into())
        );
        let own = ProjectScope {
            everywhere: None,
            projects: BTreeMap::from([(p, ProjectRole::Developer)]),
            only: None,
        };
        assert_eq!(
            not_a_project_manager(&own, p, "manage this project's keys").detail,
            Some(
                "Only workspace owners and admins, or this project's admins, manage this project's keys."
                    .into()
            )
        );
    }

    use super::*;

    fn caller(user: bool, role: Option<OrgRole>) -> Caller {
        Caller {
            org_id: Uuid::now_v7(),
            user: user.then(Uuid::now_v7),
            org_role: role,
            dev: !user,
            held: Held::NONE,
        }
    }

    #[test]
    fn owners_admins_and_project_admins_manage_production() {
        let p = Uuid::now_v7();
        let none = ProjectScope::default();
        assert!(manages_production(&caller(false, None), &none, p));
        assert!(manages_production(
            &caller(true, Some(OrgRole::Owner)),
            &none,
            p
        ));
        assert!(manages_production(
            &caller(true, Some(OrgRole::Admin)),
            &none,
            p
        ));
        assert!(!manages_production(&caller(true, None), &none, p));
        let member = caller(true, Some(OrgRole::Member));
        assert!(!manages_production(&member, &none, p));
        let project_admin = ProjectScope {
            everywhere: None,
            projects: [(p, ProjectRole::Admin)].into_iter().collect(),
            only: None,
        };
        assert!(manages_production(&member, &project_admin, p));
        assert!(!manages_production(&member, &project_admin, Uuid::now_v7()));
        // The open build's "admin of every project" is not a project admin role.
        let everyone_admin = ProjectScope {
            everywhere: Some(ProjectRole::Admin),
            ..ProjectScope::default()
        };
        assert!(!manages_production(&member, &everyone_admin, p));
        let developer = ProjectScope {
            everywhere: None,
            projects: [(p, ProjectRole::Developer)].into_iter().collect(),
            only: None,
        };
        assert!(!manages_production(&member, &developer, p));
    }

    #[test]
    fn keys_round_trip() {
        for k in PolicyKey::ALL {
            assert_eq!(PolicyKey::parse(k.as_str()), Some(k));
            assert_eq!(k.code().as_str(), k.as_str());
        }
        assert_eq!(PolicyKey::parse("nope"), None);
    }
}
