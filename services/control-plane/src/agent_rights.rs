//! Who may act on agents, their grants and the workspace-wide agent controls (owner decision,
//! 2026-12-05; the roles page in `locksmith-roadmap docs/admin/building-blocks/roles-and-capabilities.md`).
//!
//! The rule: you can only give what you can use yourself, and only the workspace's owners and
//! admins act on the whole workspace.
//!
//! * Workspace managers: owners and admins, the owner of a personal workspace, and the dev org
//!   header (no person). They act on every agent, grant and switch.
//! * An agent's own people: the person who connected it (a person's agent) and the person who
//!   registered it (`agents.created_by`). They manage that agent: delete it, reset its enrollment
//!   secret, block it, end its sessions, revoke its grants.
//! * Anyone else may revoke a grant they could have given: developer or admin on the secret's
//!   project, and for a production secret, one who manages production there.
//!
//! These are role checks only: unlock, export, read and write are never gated by a plan.

use sqlx_postgres::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::auth::{OrgBinding, OrgRole};
use crate::db::sql;
use crate::policy::{self, PolicyKey};
use crate::problem::ApiError;
use crate::project_access::{Access, ProjectRole};

/// Whether the caller manages the whole workspace: an owner or admin, the owner of a personal
/// workspace (a signed-in person with no membership row, which the binding allows only there),
/// or the dev org header.
pub fn manages_workspace(org: &OrgBinding) -> bool {
    match (org.user, org.role) {
        (None, _) => true,
        (Some(_), None | Some(OrgRole::Owner | OrgRole::Admin)) => true,
        (Some(_), Some(OrgRole::Member)) => false,
    }
}

/// `403` unless the caller manages the workspace.
pub fn require_manager(org: &OrgBinding) -> Result<(), ApiError> {
    if manages_workspace(org) {
        Ok(())
    } else {
        Err(ApiError::forbidden())
    }
}

/// The people an agent belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentPeople {
    /// The person who connected it from an MCP client: set for a person's agent.
    pub person: Option<Uuid>,
    /// The person who registered it with `POST /v1/agents`.
    pub registered_by: Option<Uuid>,
}

impl AgentPeople {
    /// Whether `user` is one of the agent's own people.
    pub fn includes(&self, user: Uuid) -> bool {
        self.person == Some(user) || self.registered_by == Some(user)
    }
}

/// The agent's people, or `None` when the agent does not exist in the bound workspace.
pub async fn agent_people(
    c: &mut PgConnection,
    agent_id: Uuid,
) -> Result<Option<AgentPeople>, ApiError> {
    let row: Option<(Option<Uuid>, Option<Uuid>)> = sql::query_as(
        "SELECT coalesce(p.connected_by, (SELECT o.created_by FROM agent_oauth_codes o \
           WHERE o.agent_id = a.id ORDER BY o.created_at LIMIT 1)), a.created_by \
         FROM agents a LEFT JOIN agent_profiles p ON p.org_id = a.org_id AND p.agent_id = a.id \
         WHERE a.id = $1",
    )
    .bind(agent_id)
    .fetch_optional(c)
    .await?;
    Ok(row.map(|(person, registered_by)| AgentPeople {
        person,
        registered_by,
    }))
}

/// A SQL condition, true when the agent aliased `a` (an `agents` row) is a person's agent and that
/// person is no longer a member of its workspace: the same rule as [`person_left`] and the
/// gateway's `blocked_agents`. List routes leave such agents, their sessions and their clients out,
/// so a removed member's agents leave other members' lists and the live-session counts. A service
/// agent (no person) never matches.
macro_rules! agent_person_left {
    () => {
        "EXISTS (SELECT 1 FROM (SELECT coalesce( \
           (SELECT lp.connected_by FROM agent_profiles lp \
            WHERE lp.org_id = a.org_id AND lp.agent_id = a.id), \
           (SELECT lo.created_by FROM agent_oauth_codes lo \
            WHERE lo.agent_id = a.id ORDER BY lo.created_at LIMIT 1)) AS person) lw \
         WHERE lw.person IS NOT NULL AND NOT EXISTS ( \
           SELECT 1 FROM memberships lm \
           WHERE lm.org_id = a.org_id AND lm.user_id = lw.person))"
    };
}
pub(crate) use agent_person_left;

/// Whether the agent is a person's agent and that person is no longer a member of the bound
/// workspace. Their agents end with their membership: no token is minted for them, and the gateway
/// refuses them. A service agent (no person) never counts.
pub async fn person_left(c: &mut PgConnection, agent_id: Uuid) -> Result<bool, sql::Error> {
    sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agents a \
           LEFT JOIN agent_profiles p ON p.org_id = a.org_id AND p.agent_id = a.id \
           CROSS JOIN LATERAL (SELECT coalesce(p.connected_by, (SELECT o.created_by \
             FROM agent_oauth_codes o WHERE o.agent_id = a.id \
             ORDER BY o.created_at LIMIT 1)) AS person) w \
           WHERE a.id = $1 AND w.person IS NOT NULL AND NOT EXISTS ( \
             SELECT 1 FROM memberships m \
             WHERE m.org_id = a.org_id AND m.user_id = w.person))",
    )
    .bind(agent_id)
    .fetch_one(c)
    .await
}

/// When the person's agents are blocked in the bound workspace (`memberships.agents_blocked_until`):
/// `None` when they are not, `Some(None)` for a block that lasts until someone unblocks them.
/// While it lasts, the gateway refuses every agent the person connected and the Connect page makes
/// no new one, so connecting the client again cannot get around a block.
pub async fn person_agents_blocked(
    c: &mut PgConnection,
    user: Uuid,
) -> Result<Option<Option<OffsetDateTime>>, ApiError> {
    let row: Option<(Option<OffsetDateTime>,)> = sql::query_as(
        "SELECT CASE WHEN isfinite(agents_blocked_until) THEN agents_blocked_until END \
         FROM memberships WHERE user_id = $1 AND agents_blocked_until > now()",
    )
    .bind(user)
    .fetch_optional(c)
    .await?;
    Ok(row.map(|(until,)| until.map(|t| t.to_offset(time::UtcOffset::UTC))))
}

/// Whether the caller is one of the agent's own people (never true for the dev header, which
/// names no person).
pub fn owns(org: &OrgBinding, people: &AgentPeople) -> bool {
    org.user.is_some_and(|me| people.includes(me))
}

/// `404` for an unknown agent, `403` unless the caller manages the workspace or the agent is
/// theirs. Returns the agent's people.
pub async fn require_own_agent(
    c: &mut PgConnection,
    org: &OrgBinding,
    agent_id: Uuid,
) -> Result<AgentPeople, ApiError> {
    let people = agent_people(c, agent_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if manages_workspace(org) || owns(org, &people) {
        Ok(people)
    } else {
        Err(ApiError::forbidden())
    }
}

/// `403` unless the caller manages the workspace: only owners and admins enroll a service agent
/// (the Roles page: "Enroll and remove agents", members no).
pub fn require_enroller(org: &OrgBinding) -> Result<(), ApiError> {
    if manages_workspace(org) {
        Ok(())
    } else {
        Err(not_an_enroller())
    }
}

fn not_an_enroller() -> ApiError {
    ApiError::new(
        crate::problem::Kind::Forbidden,
        "Only workspace owners and admins enroll and remove service agents.",
    )
}

/// `404` for an unknown agent, `403` unless the caller manages the workspace or the agent is the
/// one the caller connected from their own client. Removing an agent and resetting its enrollment
/// secret are enrolling: a member who registered a service agent before this rule does not keep
/// them. Returns the agent's people.
pub async fn require_agent_remover(
    c: &mut PgConnection,
    org: &OrgBinding,
    agent_id: Uuid,
) -> Result<AgentPeople, ApiError> {
    let people = agent_people(c, agent_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let own_client = people.person.is_some() && people.person == org.user;
    if manages_workspace(org) || own_client {
        Ok(people)
    } else {
        Err(not_an_enroller())
    }
}

/// A grant may go to this agent: a workspace manager gives to any agent; anyone else to their
/// own agent or to a service agent (one no person connected). A person's agent never gets
/// another person's access.
pub fn may_grant_to(org: &OrgBinding, people: &AgentPeople) -> Result<(), ApiError> {
    if manages_workspace(org) || owns(org, people) || people.person.is_none() {
        Ok(())
    } else {
        Err(ApiError::forbidden())
    }
}

/// Whether the caller could give a grant on this secret: developer or admin on its project, and
/// for a production secret (while `protect_production` is on) one who manages production
/// there. `None` for a secret that does not exist or that the caller may not see.
pub async fn could_give(
    c: &mut PgConnection,
    access: &Access,
    secret_id: Uuid,
) -> Result<Option<bool>, ApiError> {
    let row: Option<(Uuid, bool)> = sql::query_as(
        "SELECT s.project_id, e.production FROM secrets s \
         JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
         WHERE s.id = $1",
    )
    .bind(secret_id)
    .fetch_optional(&mut *c)
    .await?;
    let Some((project_id, production)) = row else {
        return Ok(None);
    };
    let scope = access.scope(c).await?;
    let Some(role) = scope.role_on(project_id) else {
        return Ok(None);
    };
    if role < ProjectRole::Developer {
        return Ok(Some(false));
    }
    if production
        && policy::enabled(c, PolicyKey::ProtectProduction).await?
        && !policy::manages_production(&access.caller(), &scope, project_id)
    {
        return Ok(Some(false));
    }
    Ok(Some(true))
}

/// The projects whose grants and events the caller sees: `None` for all of them (a workspace
/// manager, or a role on every project).
pub async fn visible_projects(
    c: &mut PgConnection,
    org: &OrgBinding,
    access: &Access,
) -> Result<Option<Vec<Uuid>>, ApiError> {
    if manages_workspace(org) {
        return Ok(None);
    }
    Ok(access.scope(c).await?.visible())
}

/// The agents that are the caller's own, as ledger actors and targets (`agent:<id>`).
pub async fn own_agent_refs(c: &mut PgConnection, user: Uuid) -> Result<Vec<String>, ApiError> {
    let ids: Vec<Uuid> = sql::query_scalar(
        "SELECT a.id FROM agents a \
         LEFT JOIN agent_profiles p ON p.org_id = a.org_id AND p.agent_id = a.id \
         WHERE a.created_by = $1 OR p.connected_by = $1 \
            OR EXISTS (SELECT 1 FROM agent_oauth_codes o WHERE o.agent_id = a.id AND o.created_by = $1)",
    )
    .bind(user)
    .fetch_all(c)
    .await?;
    Ok(ids
        .into_iter()
        .map(|id| format!("agent:{}", id.hyphenated()))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn org(user: bool, role: Option<OrgRole>) -> OrgBinding {
        OrgBinding {
            org_id: Uuid::now_v7(),
            role,
            member: None,
            user: user.then(Uuid::now_v7),
        }
    }

    #[test]
    fn owners_admins_personal_owners_and_the_dev_header_manage_the_workspace() {
        assert!(manages_workspace(&org(false, None)));
        assert!(manages_workspace(&org(true, None)));
        assert!(manages_workspace(&org(true, Some(OrgRole::Owner))));
        assert!(manages_workspace(&org(true, Some(OrgRole::Admin))));
        assert!(!manages_workspace(&org(true, Some(OrgRole::Member))));
        assert!(require_manager(&org(true, Some(OrgRole::Member))).is_err());
    }

    #[test]
    fn a_member_grants_to_their_own_agent_or_a_service_agent_only() {
        let member = org(true, Some(OrgRole::Member));
        let me = member.user.unwrap();
        let someone = Uuid::now_v7();
        let mine = AgentPeople {
            person: Some(me),
            registered_by: None,
        };
        let registered = AgentPeople {
            person: None,
            registered_by: Some(me),
        };
        let theirs = AgentPeople {
            person: Some(someone),
            registered_by: None,
        };
        let service = AgentPeople {
            person: None,
            registered_by: Some(someone),
        };
        assert!(may_grant_to(&member, &mine).is_ok());
        assert!(may_grant_to(&member, &registered).is_ok());
        assert!(may_grant_to(&member, &service).is_ok());
        assert!(may_grant_to(&member, &theirs).is_err());
        assert!(may_grant_to(&org(true, Some(OrgRole::Admin)), &theirs).is_ok());
        assert!(owns(&member, &mine) && owns(&member, &registered));
        assert!(!owns(&member, &theirs) && !owns(&member, &service));
        assert!(!owns(&org(false, None), &mine));
    }
}
