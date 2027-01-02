//! Who may approve, and passes that end when that changes.

use super::*;

/// The environments whose agents' calls the caller was chosen to approve.
pub(super) async fn approver_environments(
    c: &mut PgConnection,
    org: &OrgBinding,
) -> Result<Vec<Uuid>, sql::Error> {
    let Some(me) = org.user else {
        return Ok(Vec::new());
    };
    sql::query_scalar(
        "SELECT e.id FROM environments e WHERE agent_calls_routed(e.id) \
           AND EXISTS (SELECT 1 FROM agent_call_approvers(e.id) d WHERE d = $1)",
    )
    .bind(me)
    .fetch_all(c)
    .await
}

/// The users chosen to approve what this approval is about, or `None` where nobody was chosen: those chosen for every
/// environment whose key it uses. Runs in the workspace's transaction.
pub(crate) async fn chosen_approvers(
    c: &mut PgConnection,
    org_id: Uuid,
    approval_id: Uuid,
) -> Result<Option<Vec<Uuid>>, sql::Error> {
    let routed: Option<bool> = sql::query_scalar(concat!(
        "SELECT ",
        routed!(),
        " FROM agent_approvals p WHERE p.org_id = $1 AND p.id = $2"
    ))
    .bind(org_id)
    .bind(approval_id)
    .fetch_optional(&mut *c)
    .await?;
    if routed != Some(true) {
        return Ok(None);
    }
    let users = sql::query_scalar(concat!(
        "WITH places AS (SELECT DISTINCT s.environment_id AS id FROM agent_approvals p, LATERAL ",
        used_keys!(),
        " JOIN secrets s ON s.id = used.id WHERE p.org_id = $1 AND p.id = $2 AND s.org_id = p.org_id) \
         SELECT d FROM places CROSS JOIN LATERAL agent_call_approvers(places.id) AS d \
         GROUP BY d HAVING count(*) = (SELECT count(*) FROM places)"
    ))
    .bind(org_id)
    .bind(approval_id)
    .fetch_all(c)
    .await?;
    Ok(Some(users))
}

/// What decides who may let a held call through, besides who the caller is.
#[derive(Debug, Clone, Copy)]
pub(super) struct Standing {
    /// An owner or admin set a limit that asks first.
    asked_by_admin: bool,
    /// Approvers were chosen for it.
    pub(super) routed: bool,
    /// The caller is one of them, for every key it uses.
    pub(super) chosen: bool,
    /// The approval policy, if there is one, takes the caller's approval now.
    pub(super) by_policy: bool,
}

impl Standing {
    pub(super) fn of_row(r: &sql::PgRow) -> Result<Self, sql::Error> {
        Ok(Self {
            asked_by_admin: r.try_get("asked_by_admin")?,
            routed: r.try_get("routed")?,
            chosen: r.try_get("chosen")?,
            by_policy: r.try_get("by_policy")?,
        })
    }

    /// As it is now, for the caller.
    pub(super) async fn read(
        c: &mut PgConnection,
        org: &OrgBinding,
        approval_id: Uuid,
    ) -> Result<Self, sql::Error> {
        let mine = approver_environments(&mut *c, org).await?;
        let row = sql::query(concat!(
            "SELECT ",
            asked_by_admin!(),
            " AS asked_by_admin, ",
            routed!(),
            " AS routed, ",
            chosen!("$2"),
            " AS chosen, agent_call_may_approve(p.id, $3) AS by_policy FROM agent_approvals p JOIN agents a ON a.org_id = p.org_id AND a.id = p.agent_id WHERE p.id = $1"
        ))
        .bind(approval_id)
        .bind(&mine)
        .bind(org.user)
        .fetch_one(c)
        .await?;
        Self::of_row(&row)
    }

    /// Whether the caller may let a held call of this agent through: whoever may change every limit; the agent's own
    /// people while no owner or admin asked for the approval and nobody was chosen for it; for other agents, a user
    /// chosen for it or, where nobody was, a member with `agents.approve`, who may still refuse it otherwise. And in
    /// every case only while the approval policy takes their approval.
    pub(super) fn may_approve(self, org: &OrgBinding, people: &AgentPeople) -> bool {
        self.by_policy && self.stands(org, people)
    }

    fn stands(self, org: &OrgBinding, people: &AgentPeople) -> bool {
        org.has(Permission::AgentsOthers)
            || if agent_rights::owns(org, people) {
                !self.asked_by_admin && !self.routed
            } else {
                self.chosen || (!self.routed && org.has(Permission::AgentsApprove))
            }
    }
}

/// Ends what was let through with an environment's keys by a user who may not approve there now that its approvers were
/// chosen anew: the agent's own people, and those no longer chosen. What an owner or admin approved stays. The caller has
/// the environment locked, which waits for a decision under way.
pub async fn end_passes_after_choosing(
    c: &mut PgConnection,
    environment_id: Uuid,
) -> Result<(), ApiError> {
    sql::query(concat!(
        "UPDATE agent_approvals p SET pass_until = now() FROM agents a, environments e \
         WHERE e.id = $1 AND p.org_id = e.org_id AND a.org_id = p.org_id AND a.id = p.agent_id \
           AND p.state = 'approved' AND p.pass_until > now() \
           AND NOT EXISTS (SELECT 1 FROM memberships m WHERE m.org_id = p.org_id AND m.user_id = p.decided_by \
                             AND m.role IN ('owner', 'admin')) \
           AND (p.decided_by IN (a.owner_user_id, a.created_by) \
                OR NOT EXISTS (SELECT 1 FROM agent_call_approvers(e.id) d WHERE d = p.decided_by)) \
           AND EXISTS (SELECT 1 FROM ",
        used_keys!(),
        " JOIN secrets s ON s.org_id = p.org_id AND s.id = used.id WHERE s.environment_id = e.id)"
    ))
    .bind(environment_id)
    .execute(c)
    .await?;
    Ok(())
}

/// Ends the approvals the agent's own people gave, except the caller's: an owner or admin has just set limits on it,
/// and what was let through before does not get past them. Waits for a decision under way.
pub(crate) async fn end_own_passes(
    c: &mut PgConnection,
    agent_id: Uuid,
    people: &AgentPeople,
    me: Option<Uuid>,
) -> Result<(), ApiError> {
    sql::query("SELECT 1 FROM agents WHERE id = $1 FOR UPDATE")
        .bind(agent_id)
        .fetch_optional(&mut *c)
        .await?;
    sql::query(
        "UPDATE agent_approvals SET pass_until = now() \
         WHERE agent_id = $1 AND state = 'approved' AND pass_until > now() \
           AND decided_by IN ($2, $3) AND decided_by IS DISTINCT FROM $4",
    )
    .bind(agent_id)
    .bind(people.person)
    .bind(people.registered_by)
    .bind(me)
    .execute(c)
    .await?;
    Ok(())
}

/// [`end_own_passes`] for every agent the limits of an environment, just set, hold for: whoever set them, since a
/// project's admin may not approve past them for their own agent either. The caller has the environment locked.
pub(crate) async fn end_environment_passes(
    c: &mut PgConnection,
    environment_id: Uuid,
) -> Result<(), ApiError> {
    sql::query(concat!(
        "UPDATE agent_approvals p SET pass_until = now() FROM agents a, environments e \
         WHERE e.id = $1 AND p.org_id = e.org_id AND a.org_id = p.org_id AND a.id = p.agent_id \
           AND p.state = 'approved' AND p.pass_until > now() \
           AND p.decided_by IN (a.owner_user_id, a.created_by) AND ",
        environment_limit_applies!(),
        " AND EXISTS (SELECT 1 FROM ",
        used_keys!(),
        " JOIN secrets s ON s.org_id = p.org_id AND s.id = used.id WHERE s.environment_id = e.id)"
    ))
    .bind(environment_id)
    .execute(c)
    .await?;
    Ok(())
}
