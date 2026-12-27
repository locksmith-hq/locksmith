//! Who may act on agents, their grants and the workspace-wide agent controls (owner decision,
//! 2026-12-05; the roles page in `locksmith-roadmap docs/admin/building-blocks/roles-and-capabilities.md`).
//!
//! The rule: you can only give what you can use yourself, and only the workspace's owners and
//! admins act on the whole workspace.
//!
//! * Holders of the workspace permission for it ([`crate::authz::Permission`], `agents.*`): owners and admins, and the dev
//!   org header (no person). They act on every agent, grant and switch.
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

use crate::auth::OrgBinding;
use crate::authz::Permission;
use crate::db::sql;
use crate::policy::{self, PolicyKey};
use crate::problem::ApiError;
use crate::project_access::{Access, ProjectRole};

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
    let row: Option<(Option<Uuid>, Option<Uuid>)> =
        sql::query_as("SELECT a.owner_user_id, a.created_by FROM agents a WHERE a.id = $1")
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
/// agent (no person) never matches. Removing a member now deletes their agents
/// ([`delete_person_agents`], migration 0096 for older ones); this stays as the guard for any path
/// that ends a membership without it.
macro_rules! agent_person_left {
    () => {
        "(a.owner_user_id IS NOT NULL AND NOT EXISTS ( \
           SELECT 1 FROM memberships lm \
           WHERE lm.org_id = a.org_id AND lm.user_id = a.owner_user_id))"
    };
}
pub(crate) use agent_person_left;

/// Whether the agent is a person's agent and that person is no longer a member of the bound
/// workspace. Their agents end with their membership: no token is minted for them, and the gateway
/// refuses them. An agent identity (no person) never counts.
pub async fn person_left(c: &mut PgConnection, agent_id: Uuid) -> Result<bool, sql::Error> {
    sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agents a \
           WHERE a.id = $1 AND a.owner_user_id IS NOT NULL AND NOT EXISTS ( \
             SELECT 1 FROM memberships m \
             WHERE m.org_id = a.org_id AND m.user_id = a.owner_user_id))",
    )
    .bind(agent_id)
    .fetch_one(c)
    .await
}

/// Delete every agent `person` connected in workspace `org_id`, when their membership there ends
/// (owner decision 2026-12-14: removing a member deletes their agents). Called right after the
/// membership row goes: by a removal or a person leaving (`DELETE /v1/orgs/current/members/{id}`)
/// and by a directory deactivating them (SCIM, in a paid build). Everything that hangs off an
/// agent (sessions, grants, profile, OAuth codes, tokens' sessions) goes with it by
/// `ON DELETE CASCADE`, and the delete triggers keep a copy of each row in `deleted_rows` until
/// the purge. Each agent gets an `agent.deleted` event that names the member. Agent identities the
/// person registered belong to the workspace and stay. Returns how many agents were deleted.
///
/// The apps the person authorized act for them too, so they are disconnected here, and the calls of those apps that wait
/// for an approval end.
pub async fn delete_person_agents(
    c: &mut PgConnection,
    org_id: Uuid,
    person: Uuid,
    actor: ls_audit::Actor,
) -> Result<usize, ApiError> {
    let apps: Vec<Uuid> = sql::query_scalar(
        "SELECT id FROM hub_connections WHERE org_id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(org_id)
    .bind(person)
    .fetch_all(&mut *c)
    .await?;
    for app in apps {
        crate::hub_connections::revoke(c, app).await?;
        crate::hub_approvals::end_of_connection(c, org_id, actor, app).await?;
    }
    let agents: Vec<(Uuid, i64)> = sql::query_as(
        "SELECT a.id, (SELECT count(*) FROM agent_grants g WHERE g.agent_id = a.id) \
           FROM agents a \
          WHERE a.org_id = $1 AND a.owner_user_id = $2 \
          ORDER BY a.created_at, a.id",
    )
    .bind(org_id)
    .bind(person)
    .fetch_all(&mut *c)
    .await?;
    if agents.is_empty() {
        return Ok(0);
    }
    let ids: Vec<Uuid> = agents.iter().map(|(id, _)| *id).collect();
    sql::query("DELETE FROM agents WHERE org_id = $1 AND id = ANY($2)")
        .bind(org_id)
        .bind(&ids)
        .execute(&mut *c)
        .await?;
    for (agent_id, grants) in &agents {
        let event = crate::audit::member_agent_deleted(actor, *agent_id, *grants, person);
        crate::audit::append(c, org_id, &event).await?;
    }
    Ok(agents.len())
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

/// `404` for an unknown agent, `403` unless the agent is the caller's or they hold `everyone`, the permission to do
/// this to any agent. Returns the agent's people.
pub async fn require_own_agent(
    c: &mut PgConnection,
    org: &OrgBinding,
    agent_id: Uuid,
    everyone: Permission,
) -> Result<AgentPeople, ApiError> {
    let people = agent_people(c, agent_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if org.has(everyone) || owns(org, &people) {
        Ok(people)
    } else {
        Err(org.refused(everyone, ApiError::forbidden()))
    }
}

/// `403` unless the caller manages the workspace: only owners and admins enroll an agent identity
/// (the Roles page: "Enroll and remove agents", members no).
pub fn require_enroller(org: &OrgBinding) -> Result<(), ApiError> {
    if org.has(Permission::AgentsManage) {
        Ok(())
    } else {
        Err(org.refused(Permission::AgentsManage, not_an_enroller()))
    }
}

fn not_an_enroller() -> ApiError {
    ApiError::new(
        crate::problem::Kind::Forbidden,
        "Only workspace owners and admins enroll and remove agent identities.",
    )
}

/// `404` for an unknown agent, `403` unless the caller manages the workspace or the agent is the
/// one the caller connected from their own client. Removing an agent and resetting its enrollment
/// secret are enrolling: a member who registered an agent identity before this rule does not keep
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
    if manages_agent(org, &people) || own_client {
        Ok(people)
    } else {
        let lacks = if org.has(Permission::AgentsManage) {
            Permission::AgentsOthers
        } else {
            Permission::AgentsManage
        };
        Err(org.refused(lacks, not_an_enroller()))
    }
}

/// Whether the caller manages this agent by permission: `agents.manage` covers agent identities, and an agent another
/// user connected takes `agents.others`.
pub fn manages_agent(org: &OrgBinding, people: &AgentPeople) -> bool {
    org.has(Permission::AgentsManage)
        && (people.person.is_none() || org.has(Permission::AgentsOthers))
}

/// `Ok` when the caller may set limits on the agent (or on one of its grants) that carry `by_admin`, and whether the
/// new ones are marked as an owner's or admin's. Limits marked so are only theirs to change; the ones a member with
/// `agents.manage` sets are not marked.
pub fn may_limit(org: &OrgBinding, people: &AgentPeople, by_admin: bool) -> Result<bool, ApiError> {
    let admin = org.has(Permission::AgentsOthers);
    if !(admin || manages_agent(org, people) || owns(org, people)) {
        return Err(org.refused(Permission::AgentsOthers, ApiError::forbidden()));
    }
    if by_admin && !admin {
        return Err(org.refused(Permission::AgentsOthers, ApiError::owner_or_admin_only()));
    }
    Ok(admin)
}

/// `Ok` when the caller may get a new way to sign in as this agent identity (a new enrollment secret, a workload that
/// is trusted as it). Whoever holds that may do all the agent may, so without `agents.others` every grant it has must
/// be one the caller could give, and it must have no MCP rule of its own that allows a tool.
pub async fn require_may_sign_in_as(
    c: &mut PgConnection,
    org: &OrgBinding,
    access: &Access,
    agent_id: Uuid,
) -> Result<(), ApiError> {
    if org.has(Permission::AgentsOthers) {
        return Ok(());
    }
    let more = || {
        org.refused(
            Permission::AgentsOthers,
            ApiError::new(
                crate::problem::Kind::Forbidden,
                "This agent can use more than you can give. Ask a workspace owner or admin.",
            ),
        )
    };
    let allowed: bool = sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM mcp_access_rules WHERE agent_id = $1 AND effect <> 'deny' \
         AND (expires_at IS NULL OR expires_at > now()))",
    )
    .bind(agent_id)
    .fetch_one(&mut *c)
    .await?;
    if allowed {
        return Err(more());
    }
    let grants: Vec<(Uuid, Option<Uuid>, Option<Uuid>)> = sql::query_as(
        "SELECT DISTINCT project_id, environment_id, secret_id FROM agent_grants \
         WHERE agent_id = $1 AND (expires_at IS NULL OR expires_at > now())",
    )
    .bind(agent_id)
    .fetch_all(&mut *c)
    .await?;
    let reach = access.reach(c).await?;
    let caller = access.caller();
    for (project, environment, secret) in grants {
        let could = match secret {
            Some(s) => crate::api::agents::check_give_secret(c, &reach, &caller, s).await,
            None => {
                crate::api::grant_batch::check_give_scope(c, &reach, &caller, project, environment)
                    .await
                    .map(|_| ())
            }
        };
        if let Err(e) = could {
            // A refusal names nothing about a secret the caller may not see; a failure stays a failure.
            return Err(if e.is_refusal() { more() } else { e });
        }
    }
    Ok(())
}

/// A grant may go to this agent: a workspace manager gives to any agent; anyone else to their
/// own agent or to an agent identity (one no person connected). A person's agent never gets
/// another person's access.
pub fn may_grant_to(org: &OrgBinding, people: &AgentPeople) -> Result<(), ApiError> {
    if org.has(Permission::AgentsGrant) || owns(org, people) || people.person.is_none() {
        Ok(())
    } else {
        Err(org.refused(Permission::AgentsGrant, ApiError::forbidden()))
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

/// The projects whose grants and events the caller sees: `None` for all of them (a holder of
/// `everything`, or a role on every project).
pub async fn visible_projects(
    c: &mut PgConnection,
    org: &OrgBinding,
    access: &Access,
    everything: Permission,
) -> Result<Option<Vec<Uuid>>, ApiError> {
    if org.has(everything) {
        return Ok(None);
    }
    Ok(access.scope(c).await?.visible())
}

/// The agents that are the caller's own, as ledger actors and targets (`agent:<id>`).
pub async fn own_agent_refs(c: &mut PgConnection, user: Uuid) -> Result<Vec<String>, ApiError> {
    let ids: Vec<Uuid> = sql::query_scalar(
        "SELECT a.id FROM agents a WHERE a.created_by = $1 OR a.owner_user_id = $1",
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
    use crate::auth::OrgRole;

    fn org(user: bool, role: Option<OrgRole>) -> OrgBinding {
        OrgBinding {
            org_id: Uuid::now_v7(),
            role,
            member: None,
            user: user.then(Uuid::now_v7),
            dev: false,
            held: crate::authz::roles::Held::NONE,
        }
    }

    #[test]
    fn a_member_grants_to_their_own_agent_or_a_agent_identity_only() {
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
