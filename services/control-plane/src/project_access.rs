//! Who may do what in a project: the seam between the open build and paid project roles.
//!
//! The project, environment and secret routes ask [`Access`] before they act. The open build has
//! one answer ([`OpenAccess`]): everyone in the workspace is an admin of every project. A paid
//! build installs its own [`ProjectAccessSource`] with
//! [`AppState::with_project_access`](crate::app::AppState::with_project_access); nothing in this
//! repository depends on it. A source decides roles only: unlock, export, read and write are
//! never gated by a plan.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sqlx_postgres::PgConnection;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth::{OrgBinding, OrgRole};
use crate::authz::Permission;
use crate::authz::roles::Held;
use crate::problem::ApiError;

/// A role on one project. `admin` manages the project, its environments and secrets;
/// `developer` adds and changes secrets; `viewer` sees names and history, never values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ProjectRole {
    Viewer,
    Developer,
    Admin,
}

/// Who a request acts for. With the dev org header there is no person, and so no org role.
#[derive(Debug, Clone, Copy)]
pub struct Caller {
    pub org_id: Uuid,
    pub user: Option<Uuid>,
    pub org_role: Option<OrgRole>,
    /// The development caller ([`OrgBinding::dev`]).
    pub dev: bool,
    /// Beyond `org_role` ([`OrgBinding::held`]). A user's agent never gets it: it reaches the projects its user does.
    pub held: Held,
}

impl Caller {
    /// Whether they hold a workspace permission: the rule of [`OrgBinding::has`], for a caller checked as someone else.
    pub fn has(&self, permission: Permission) -> bool {
        self.dev
            || self.held.service_holds(permission)
            || (self.user.is_some()
                && self.held.user_holds(self.org_role, permission)
                && self.held.allows(permission))
    }
}

impl From<OrgBinding> for Caller {
    fn from(org: OrgBinding) -> Self {
        Self {
            org_id: org.org_id,
            user: org.user,
            org_role: org.role,
            dev: org.dev,
            held: org.held,
        }
    }
}

/// A caller's reach: one role on every project of the workspace, and roles on single projects.
/// The higher of the two counts.
#[derive(Debug, Clone, Default)]
pub struct ProjectScope {
    pub everywhere: Option<ProjectRole>,
    pub projects: BTreeMap<Uuid, ProjectRole>,
    /// When set, no other project is reached, whatever the two above say (an API key for chosen projects). A source
    /// leaves it out; [`Access::scope`] sets it.
    pub only: Option<Vec<Uuid>>,
}

impl ProjectScope {
    fn within(&self, project_id: Uuid) -> bool {
        self.only.as_ref().is_none_or(|o| o.contains(&project_id))
    }

    /// The caller's role on one project, if they may open it.
    pub fn role_on(&self, project_id: Uuid) -> Option<ProjectRole> {
        if !self.within(project_id) {
            return None;
        }
        self.everywhere.max(self.projects.get(&project_id).copied())
    }

    /// `404` when the caller may not open the project (the same answer as one that does not
    /// exist), `403` when they may open it with a role below `need`.
    pub fn require(&self, project_id: Uuid, need: ProjectRole) -> Result<ProjectRole, ApiError> {
        let role = self.role_on(project_id).ok_or_else(ApiError::not_found)?;
        if role < need {
            return Err(ApiError::forbidden());
        }
        Ok(role)
    }

    /// The projects the caller may open: `None` for all of them.
    pub fn visible(&self) -> Option<Vec<Uuid>> {
        match (self.everywhere, &self.only) {
            (Some(_), None) => None,
            (Some(_), Some(only)) => Some(only.clone()),
            (None, _) => Some(
                self.projects
                    .keys()
                    .copied()
                    .filter(|p| self.within(*p))
                    .collect(),
            ),
        }
    }
}

/// A key or a whole environment given to the caller, to them or to one of their groups (PK-1,
/// PK-2). Unexpired only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Granted {
    pub project_id: Uuid,
    pub environment_id: Uuid,
    /// `None`: every secret of the environment, new ones included.
    pub secret_id: Option<Uuid>,
    /// Also writes new versions (PK-4).
    pub can_write: bool,
}

/// A caller's whole reach: project roles, and grants that add to them (never take away).
#[derive(Debug, Clone, Default)]
pub struct Reach {
    pub scope: ProjectScope,
    pub grants: Vec<Granted>,
}

/// See [`Reach::readable`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Readable {
    /// Everything in these projects.
    pub projects: Vec<Uuid>,
    /// Every secret of these environments.
    pub environments: Vec<Uuid>,
    /// These secrets.
    pub secrets: Vec<Uuid>,
    /// The environments a grant reaches into, wholly or for one secret: they are listed, not all their secrets.
    pub open: Vec<Uuid>,
}

impl Reach {
    /// Whether the caller may open the project: a role on it, or a grant in it.
    pub fn opens(&self, project_id: Uuid) -> bool {
        self.scope.role_on(project_id).is_some()
            || self.grants.iter().any(|g| g.project_id == project_id)
    }

    /// `404` unless the caller may open the project.
    pub fn require_open(&self, project_id: Uuid) -> Result<(), ApiError> {
        if self.opens(project_id) {
            Ok(())
        } else {
            Err(ApiError::not_found())
        }
    }

    /// Whether the caller opens the project only through grants (no role on it): they then see
    /// only the granted environments and secrets.
    pub fn granted_only(&self, project_id: Uuid) -> bool {
        self.scope.role_on(project_id).is_none() && self.opens(project_id)
    }

    /// The projects the caller may open: `None` for all of them.
    pub fn visible(&self) -> Option<Vec<Uuid>> {
        let mut ids = self.scope.visible()?;
        for g in &self.grants {
            if !ids.contains(&g.project_id) {
                ids.push(g.project_id);
            }
        }
        Some(ids)
    }

    /// What the caller may read across all projects, as three lists a query compares with: the projects they have a role
    /// on, the environments and the single secrets granted to them. `None` for the whole workspace.
    pub fn readable(&self) -> Option<Readable> {
        let projects = self.scope.visible()?;
        let (mut open, mut environments, mut secrets) = (Vec::new(), Vec::new(), Vec::new());
        for g in &self.grants {
            open.push(g.environment_id);
            match g.secret_id {
                Some(s) => secrets.push(s),
                None => environments.push(g.environment_id),
            }
        }
        Some(Readable {
            projects,
            environments,
            secrets,
            open,
        })
    }

    /// The grant on one secret (directly or through its whole environment): `Some(can_write)`,
    /// the stronger of several.
    pub fn granted(&self, project_id: Uuid, environment_id: Uuid, secret_id: Uuid) -> Option<bool> {
        self.grants
            .iter()
            .filter(|g| {
                g.project_id == project_id
                    && g.environment_id == environment_id
                    && g.secret_id.is_none_or(|s| s == secret_id)
            })
            .map(|g| g.can_write)
            .max()
    }

    /// Whether the caller sees the secret's name: any role on its project, or a grant on it.
    pub fn sees(&self, project_id: Uuid, environment_id: Uuid, secret_id: Uuid) -> bool {
        self.scope.role_on(project_id).is_some()
            || self
                .granted(project_id, environment_id, secret_id)
                .is_some()
    }

    /// The grant on a whole environment: `Some(can_write)`.
    pub fn granted_environment(&self, project_id: Uuid, environment_id: Uuid) -> Option<bool> {
        self.grants
            .iter()
            .filter(|g| {
                g.project_id == project_id
                    && g.environment_id == environment_id
                    && g.secret_id.is_none()
            })
            .map(|g| g.can_write)
            .max()
    }

    /// Whether any grant reaches into the environment, and whether one of them writes.
    pub fn granted_in(&self, project_id: Uuid, environment_id: Uuid) -> Option<bool> {
        self.grants
            .iter()
            .filter(|g| g.project_id == project_id && g.environment_id == environment_id)
            .map(|g| g.can_write)
            .max()
    }

    /// For a caller who opens the project through grants only: the environments they reach and
    /// the single secrets granted (an environment grant shows every secret in it).
    pub fn granted_targets(&self, project_id: Uuid) -> (Vec<Uuid>, Vec<Uuid>, Vec<Uuid>) {
        let mut environments = Vec::new();
        let mut whole = Vec::new();
        let mut secrets = Vec::new();
        for g in self.grants.iter().filter(|g| g.project_id == project_id) {
            if !environments.contains(&g.environment_id) {
                environments.push(g.environment_id);
            }
            match g.secret_id {
                Some(s) => secrets.push(s),
                None => whole.push(g.environment_id),
            }
        }
        (environments, whole, secrets)
    }
}

/// The unexpired grants of one person, to them or to one of their groups. A grant to one of their agents is that agent's
/// alone ([`given_to_agent`]).
pub async fn grants_of(c: &mut PgConnection, user: Option<Uuid>) -> Result<Vec<Granted>, ApiError> {
    grants(c, user, true).await
}

/// As [`grants_of`]; without `ending`, only those with no end that no access request gave.
async fn grants(
    c: &mut PgConnection,
    user: Option<Uuid>,
    ending: bool,
) -> Result<Vec<Granted>, ApiError> {
    let Some(user) = user else {
        return Ok(Vec::new());
    };
    // A project-wide grant (no environment) stands for a whole-environment grant on each environment the
    // project has now, so environments added later are covered too.
    let rows: Vec<(Uuid, Uuid, Option<Uuid>, bool)> = crate::db::sql::query_as(
        "SELECT g.project_id, coalesce(g.environment_id, e.id), g.secret_id, g.can_write \
         FROM access_grants g \
         LEFT JOIN environments e ON g.environment_id IS NULL \
           AND e.org_id = g.org_id AND e.project_id = g.project_id \
         WHERE (g.expires_at IS NULL OR g.expires_at > now()) \
         AND (g.environment_id IS NOT NULL OR e.id IS NOT NULL) AND g.agent_id IS NULL \
         AND ($2 OR (g.request_id IS NULL AND g.expires_at IS NULL)) \
         AND (g.user_id = $1 OR g.group_id IN (SELECT group_id FROM group_members WHERE user_id = $1))",
    )
    .bind(user)
    .bind(ending)
    .fetch_all(c)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(project_id, environment_id, secret_id, can_write)| Granted {
                project_id,
                environment_id,
                secret_id,
                can_write,
            },
        )
        .collect())
}

/// A secret given to one agent of a user, beyond what the user may use themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GivenToAgent {
    pub grant_id: Uuid,
    pub secret_id: Uuid,
    /// Access of this kind comes from a request, so it always ends.
    pub expires_at: OffsetDateTime,
}

/// The secrets given to this one agent of a user (`access_grants.agent_id`) that it may use now, each once, by the grant
/// that lasts longest. Only while the user it was given for is the agent's own: leaving the workspace takes the grants
/// with it. A disabled secret is left out. `among`: look at these secrets only.
pub async fn given_to_agent(
    c: &mut PgConnection,
    agent_id: Uuid,
    among: Option<&[Uuid]>,
) -> Result<Vec<GivenToAgent>, ApiError> {
    let rows: Vec<(Uuid, Uuid, OffsetDateTime)> = crate::db::sql::query_as(
        "SELECT DISTINCT ON (s.id) g.id, s.id, g.expires_at FROM access_grants g \
         JOIN agents a ON a.org_id = g.org_id AND a.id = g.agent_id AND a.owner_user_id = g.user_id \
         JOIN secrets s ON s.org_id = g.org_id AND s.project_id = g.project_id \
           AND (g.environment_id IS NULL OR s.environment_id = g.environment_id) \
           AND (g.secret_id IS NULL OR s.id = g.secret_id) \
         WHERE g.agent_id = $1 AND g.expires_at > now() AND s.disabled_at IS NULL \
           AND ($2::uuid[] IS NULL OR s.id = ANY($2)) \
         ORDER BY s.id, g.expires_at DESC, g.id",
    )
    .bind(agent_id)
    .bind(among)
    .fetch_all(c)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(grant_id, secret_id, expires_at)| GivenToAgent {
            grant_id,
            secret_id,
            expires_at: expires_at.to_offset(time::UtcOffset::UTC),
        })
        .collect())
}

pub type AccessFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, ApiError>> + Send + 'a>>;

/// Where project roles come from. Both methods run in the request's tenant transaction.
pub trait ProjectAccessSource: Send + Sync {
    fn scope<'a>(
        &'a self,
        c: &'a mut PgConnection,
        caller: Caller,
    ) -> AccessFuture<'a, ProjectScope>;

    /// Runs right after a project is created, in the creating transaction (a paid source makes
    /// the creator the project's admin).
    fn created<'a>(
        &'a self,
        _c: &'a mut PgConnection,
        _caller: Caller,
        _project_id: Uuid,
    ) -> AccessFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// Whether an invite may carry groups and project roles ([`InviteAccess`]) that [`Self::joined`] applies. The open
    /// build gives every member every project, so it has nothing to apply and the API refuses them.
    fn applies_invite_access(&self) -> bool {
        false
    }

    /// Runs when an invite is accepted, in the accepting transaction bound to the invite's workspace, right after the
    /// membership is inserted: a paid source puts the new member in the invite's groups and gives them its project
    /// roles, skipping any group or project deleted since the invite was made.
    fn joined<'a>(
        &'a self,
        _c: &'a mut PgConnection,
        _org_id: Uuid,
        _user: Uuid,
        _access: &'a InviteAccess,
    ) -> AccessFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// The member `user` reports to now, who is asked first when they ask for access. `None` when they have no manager
    /// who can answer. The open build knows of none.
    ///
    /// Call it before the transaction writes an audit event: a build that first brings its managers up to date takes
    /// its lock and then the audit log's, and the other way round two of them block each other.
    fn manager_of<'a>(
        &'a self,
        _c: &'a mut PgConnection,
        _org_id: Uuid,
        _user: Uuid,
    ) -> AccessFuture<'a, Option<Uuid>> {
        Box::pin(async { Ok(None) })
    }

    /// The members who report to `user`, for lists. It may be a little behind [`Self::manager_of`], which is what an
    /// answer to a request is checked with.
    fn reports_of<'a>(
        &'a self,
        _c: &'a mut PgConnection,
        _org_id: Uuid,
        _user: Uuid,
    ) -> AccessFuture<'a, Vec<Uuid>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// What an invite gives besides its workspace role, as the `invites.access` column keeps it (migration 0089): groups
/// to join and roles on single projects, by internal id.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteAccess {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<Uuid>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<InviteProjectRole>,
}

impl InviteAccess {
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty() && self.projects.is_empty()
    }
}

/// A role on one project, given by an invite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteProjectRole {
    pub project: Uuid,
    pub role: ProjectRole,
}

/// The open build: every member is an admin of every project.
#[derive(Debug, Default)]
pub struct OpenAccess;

impl ProjectAccessSource for OpenAccess {
    fn scope<'a>(
        &'a self,
        _c: &'a mut PgConnection,
        _caller: Caller,
    ) -> AccessFuture<'a, ProjectScope> {
        Box::pin(async {
            Ok(ProjectScope {
                everywhere: Some(ProjectRole::Admin),
                ..ProjectScope::default()
            })
        })
    }
}

/// The installed source, bound to one request's caller.
#[derive(Clone)]
pub struct Access {
    source: Arc<dyn ProjectAccessSource>,
    caller: Caller,
}

impl Access {
    pub(crate) fn new(source: Arc<dyn ProjectAccessSource>, org: OrgBinding) -> Self {
        Self {
            source,
            caller: org.into(),
        }
    }

    /// The source bound to a caller that is not the request's (a person's agent, checked as its
    /// person).
    pub(crate) fn for_caller(source: Arc<dyn ProjectAccessSource>, caller: Caller) -> Self {
        Self { source, caller }
    }

    /// Who this access answers for.
    pub fn caller(&self) -> Caller {
        self.caller
    }

    pub async fn scope(&self, c: &mut PgConnection) -> Result<ProjectScope, ApiError> {
        let key = self.caller.held.key();
        // A service account is in no group and has no project role, so the source knows nothing of it. Its own access
        // says which projects it opens, and what it may do there was checked for its route.
        let mut scope = if self.caller.held.service_account().is_some() {
            ProjectScope {
                everywhere: Some(ProjectRole::Admin),
                ..ProjectScope::default()
            }
        } else {
            self.source.scope(c, self.caller).await?
        };
        if let Some(key) = key.filter(|k| !k.all_projects) {
            scope.only = Some(crate::api_keys::projects_of(c, key).await?);
        }
        Ok(scope)
    }

    /// The caller's roles and grants.
    pub async fn reach(&self, c: &mut PgConnection) -> Result<Reach, ApiError> {
        self.reach_with(c, true).await
    }

    /// The caller's reach by roles and grants with no end: without what they were given for a while, on a request or
    /// by an admin.
    pub(crate) async fn lasting_reach(&self, c: &mut PgConnection) -> Result<Reach, ApiError> {
        self.reach_with(c, false).await
    }

    async fn reach_with(&self, c: &mut PgConnection, ending: bool) -> Result<Reach, ApiError> {
        let scope = self.scope(c).await?;
        let mut grants = grants(c, self.caller.user, ending).await?;
        grants.retain(|g| scope.within(g.project_id));
        Ok(Reach { scope, grants })
    }

    /// `404` unless the caller may open the project, by a role or a grant. Returns their reach.
    pub async fn require_open(
        &self,
        c: &mut PgConnection,
        project_id: Uuid,
    ) -> Result<Reach, ApiError> {
        let reach = self.reach(c).await?;
        reach.require_open(project_id)?;
        Ok(reach)
    }

    /// Writing one secret (a new version, its name): see [`crate::policy::check_write`].
    pub async fn require_secret_write(
        &self,
        c: &mut PgConnection,
        project_id: Uuid,
        environment_id: Uuid,
        secret_id: Uuid,
    ) -> Result<(), ApiError> {
        let reach = self.reach(c).await?;
        let facts = crate::policy::secret_facts(c, project_id, environment_id, secret_id)
            .await?
            .filter(|_| reach.opens(project_id))
            .ok_or_else(ApiError::not_found)?;
        crate::policy::check_write(c, &self.caller, &reach, &facts).await
    }

    /// Writing in one environment (a new secret; with `any_secret`, fetching its seal key, which
    /// a grant to write one secret of it also allows): see [`crate::policy::check_environment_write`].
    pub async fn require_environment_write(
        &self,
        c: &mut PgConnection,
        project_id: Uuid,
        environment_id: Uuid,
        any_secret: bool,
    ) -> Result<(), ApiError> {
        let reach = self.reach(c).await?;
        crate::policy::check_environment_write(
            c,
            &self.caller,
            &reach,
            project_id,
            environment_id,
            any_secret,
        )
        .await
    }

    /// See [`ProjectScope::require`].
    pub async fn require(
        &self,
        c: &mut PgConnection,
        project_id: Uuid,
        need: ProjectRole,
    ) -> Result<ProjectRole, ApiError> {
        self.scope(c).await?.require(project_id, need)
    }

    pub async fn created(&self, c: &mut PgConnection, project_id: Uuid) -> Result<(), ApiError> {
        // It makes the creator the project's admin; a service account has no roles.
        if self.caller.held.service_account().is_some() {
            return Ok(());
        }
        self.source.created(c, self.caller, project_id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(everywhere: Option<ProjectRole>, on: &[(Uuid, ProjectRole)]) -> ProjectScope {
        ProjectScope {
            everywhere,
            projects: on.iter().copied().collect(),
            only: None,
        }
    }

    #[test]
    fn the_higher_of_the_workspace_role_and_the_project_role_counts() {
        let p = Uuid::now_v7();
        let s = scope(Some(ProjectRole::Viewer), &[(p, ProjectRole::Developer)]);
        assert_eq!(s.role_on(p), Some(ProjectRole::Developer));
        assert_eq!(s.role_on(Uuid::now_v7()), Some(ProjectRole::Viewer));
        let s = scope(Some(ProjectRole::Admin), &[(p, ProjectRole::Viewer)]);
        assert_eq!(s.role_on(p), Some(ProjectRole::Admin));
    }

    #[test]
    fn a_project_out_of_reach_is_not_found_and_a_low_role_is_forbidden() {
        let p = Uuid::now_v7();
        let s = scope(None, &[(p, ProjectRole::Viewer)]);
        assert_eq!(
            s.require(p, ProjectRole::Viewer).ok(),
            Some(ProjectRole::Viewer)
        );
        let low = s.require(p, ProjectRole::Developer).unwrap_err();
        assert_eq!(low.kind, crate::problem::Kind::Forbidden);
        let out = s.require(Uuid::now_v7(), ProjectRole::Viewer).unwrap_err();
        assert_eq!(out.kind, crate::problem::Kind::NotFound);
    }

    #[test]
    fn visible_is_everything_with_a_workspace_role_and_else_the_listed_projects() {
        let p = Uuid::now_v7();
        assert_eq!(scope(Some(ProjectRole::Viewer), &[]).visible(), None);
        assert_eq!(
            scope(None, &[(p, ProjectRole::Admin)]).visible(),
            Some(vec![p])
        );
        assert_eq!(scope(None, &[]).visible(), Some(vec![]));
    }

    #[test]
    fn chosen_projects_take_away_and_never_add() {
        let (chosen, other) = (Uuid::now_v7(), Uuid::now_v7());
        let everywhere = ProjectScope {
            only: Some(vec![chosen]),
            ..scope(Some(ProjectRole::Admin), &[])
        };
        assert_eq!(everywhere.role_on(chosen), Some(ProjectRole::Admin));
        assert_eq!(everywhere.role_on(other), None);
        assert_eq!(everywhere.visible(), Some(vec![chosen]));
        // A role every member holds does not become one given on the project: that would manage production.
        assert!(everywhere.projects.is_empty());
        let no_role = ProjectScope {
            only: Some(vec![chosen]),
            ..scope(None, &[(other, ProjectRole::Admin)])
        };
        assert_eq!(no_role.role_on(chosen), None);
        assert_eq!(no_role.visible(), Some(vec![]));
    }
}
