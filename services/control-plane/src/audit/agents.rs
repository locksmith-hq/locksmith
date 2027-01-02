//! Agents, their sessions, limits and holds.

use super::*;

/// `agent.created`.
pub fn agent_created(actor: Actor, agent_id: Uuid) -> Event {
    admin(
        kind::AGENT_CREATED,
        actor,
        Target::Agent(agent_id),
        Attrs::new(),
    )
}

/// `agent.rotated`: the enrollment secret was replaced.
pub fn agent_rotated(actor: Actor, agent_id: Uuid) -> Event {
    admin(
        kind::AGENT_ROTATED,
        actor,
        Target::Agent(agent_id),
        Attrs::new(),
    )
}

/// `agent.deleted`, with the number of grants the delete revoked (they cascade).
pub fn agent_deleted(actor: Actor, agent_id: Uuid, grants_revoked: i64) -> Event {
    admin(
        kind::AGENT_DELETED,
        actor,
        Target::Agent(agent_id),
        Attrs::new().int(attr::GRANTS_REVOKED, grants_revoked),
    )
}

/// `agent.deleted` for a person's agent deleted because the person's membership ended: also names
/// the member (`member_id`).
pub fn member_agent_deleted(
    actor: Actor,
    agent_id: Uuid,
    grants_revoked: i64,
    member: Uuid,
) -> Event {
    admin(
        kind::AGENT_DELETED,
        actor,
        Target::Agent(agent_id),
        Attrs::new()
            .int(attr::GRANTS_REVOKED, grants_revoked)
            .id(attr::MEMBER_ID, member),
    )
}

/// `session.revoked` for one session: the agent, and the session's id (never its token id).
pub fn session_revoked(actor: Actor, agent_id: Uuid, session_id: Uuid) -> Event {
    admin(
        kind::SESSION_REVOKED,
        actor,
        Target::Agent(agent_id),
        Attrs::new().id(attr::SESSION_ID, session_id),
    )
}

/// `session.revoked` for every live session of the org at once, with how many were revoked.
pub fn sessions_revoked(actor: Actor, org_id: Uuid, revoked: i64) -> Event {
    admin(
        kind::SESSION_REVOKED,
        actor,
        Target::Org(org_id),
        Attrs::new().int(attr::SESSIONS_REVOKED, revoked),
    )
}

/// `agents.paused` or `agents.resumed`: the org-wide pause changed.
pub fn agents_paused(actor: Actor, org_id: Uuid, paused: bool) -> Event {
    let kind = if paused {
        kind::AGENTS_PAUSED
    } else {
        kind::AGENTS_RESUMED
    };
    admin(kind, actor, Target::Org(org_id), Attrs::new())
}

/// `workspace.held` or `workspace.released`: a hold on the workspace changed ([`crate::holds`]).
/// Records the hold's key and, when placed, what it stops; never its reason text.
pub fn workspace_hold(
    actor: Actor,
    org_id: Uuid,
    key: ls_audit::Text,
    stops: Option<ls_audit::Text>,
) -> Event {
    let mut attrs = Attrs::new().text(attr::HOLD, key);
    let kind = match stops {
        Some(stops) => {
            attrs = attrs.text(attr::STOPS, stops);
            kind::WORKSPACE_HELD
        }
        None => kind::WORKSPACE_RELEASED,
    };
    admin(kind, actor, Target::Org(org_id), attrs)
}

/// `agent.blocked` or `agent.unblocked`.
pub fn agent_blocked(actor: Actor, agent_id: Uuid, blocked: bool) -> Event {
    let kind = if blocked {
        kind::AGENT_BLOCKED
    } else {
        kind::AGENT_UNBLOCKED
    };
    admin(kind, actor, Target::Agent(agent_id), Attrs::new())
}

/// `member.agents_blocked` or `member.agents_unblocked`: the org, with the person whose agents
/// they are.
pub fn member_agents_blocked(actor: Actor, org_id: Uuid, member: Uuid, blocked: bool) -> Event {
    let kind = if blocked {
        kind::MEMBER_AGENTS_BLOCKED
    } else {
        kind::MEMBER_AGENTS_UNBLOCKED
    };
    admin(
        kind,
        actor,
        Target::Org(org_id),
        Attrs::new().id(attr::MEMBER_ID, member),
    )
}

/// `agent.sign_in_ending`: an MCP client's sign-in for the agent ends in `days_left` days.
pub fn agent_sign_in_ending(agent_id: Uuid, days_left: i64) -> Event {
    admin(
        kind::AGENT_SIGN_IN_ENDING,
        Actor::Service(ls_audit::service::CONTROL_PLANE),
        Target::Agent(agent_id),
        Attrs::new().int(attr::DAYS_LEFT, days_left),
    )
}

/// `org.agent_sign_in_changed`: how many days an MCP client's agent sign-in lasts.
pub fn org_agent_sign_in_changed(actor: Actor, org_id: Uuid, days: i64) -> Event {
    admin(
        kind::ORG_AGENT_SIGN_IN_CHANGED,
        actor,
        Target::Org(org_id),
        Attrs::new().int(attr::DAYS, days),
    )
}

/// `org.agent_hooks_changed`: whether the workspace keeps agent hooks on in every member's desktop app.
pub fn org_agent_hooks_changed(actor: Actor, org_id: Uuid, on: bool) -> Event {
    admin(
        kind::ORG_AGENT_HOOKS_CHANGED,
        actor,
        Target::Org(org_id),
        Attrs::new().code(attr::ENABLED, on_off(on)),
    )
}

/// `org.agent_idle_changed`: after how many idle days an MCP client's agent sign-in ends (0: never).
pub fn org_agent_idle_changed(actor: Actor, org_id: Uuid, days: i64) -> Event {
    admin(
        kind::ORG_AGENT_IDLE_CHANGED,
        actor,
        Target::Org(org_id),
        Attrs::new().int(attr::DAYS, days),
    )
}

/// `org.credential_days_changed`: how many days an agent identity's enrollment secret lasts.
pub fn org_credential_days_changed(actor: Actor, org_id: Uuid, days: i64) -> Event {
    admin(
        kind::ORG_CREDENTIAL_DAYS_CHANGED,
        actor,
        Target::Org(org_id),
        Attrs::new().int(attr::DAYS, days),
    )
}

/// What the ledger says of a limits document: how many rules it has on HTTP calls, never their patterns, and what it
/// says of each other kind of access. `None`: the limits were taken off.
pub(super) fn limits_attrs(attrs: Attrs, limits: Option<&Limits>) -> Attrs {
    let Some(l) = limits else {
        return attrs.code(attr::REASON, Code::new("cleared"));
    };
    let effect = |e: Effect| match e {
        Effect::Allow => Code::new("allow"),
        Effect::Approve => Code::new("approve"),
        Effect::Deny => Code::new("deny"),
    };
    attrs
        .int(
            attr::COUNT,
            i64::try_from(l.rules.len()).unwrap_or(i64::MAX),
        )
        .code(
            attr::LIMIT_GIT,
            match l.git() {
                GitAccess::Allow => Code::new("allow"),
                GitAccess::ApproveDelete => Code::new("approve_delete"),
                GitAccess::ApprovePush => Code::new("approve_push"),
                GitAccess::Deny => Code::new("deny"),
            },
        )
        .code(attr::LIMIT_DATABASES, effect(l.databases()))
        .code(attr::LIMIT_CLOUD, effect(l.cloud()))
        .code(
            attr::LIMIT_MCP,
            match l.mcp() {
                McpAccess::Rules => Code::new("rules"),
                McpAccess::Deny => Code::new("deny"),
            },
        )
}

/// `agent.limited`: limits were set on an agent, changed or taken off.
pub fn agent_limited(actor: Actor, agent_id: Uuid, limits: Option<&Limits>) -> Event {
    let attrs = limits_attrs(Attrs::new(), limits);
    admin(kind::AGENT_LIMITED, actor, Target::Agent(agent_id), attrs)
}

/// `grant.limited`: limits were set on one of an agent's grants, changed or taken off.
pub fn grant_limited(
    actor: Actor,
    grant_id: Uuid,
    agent_id: Uuid,
    limits: Option<&Limits>,
) -> Event {
    let attrs = limits_attrs(Attrs::new().id(attr::AGENT_ID, agent_id), limits);
    admin(kind::GRANT_LIMITED, actor, Target::Grant(grant_id), attrs)
}

/// `agent.approval_requested`: an agent's call waits for a person's yes. The approval and the key it is about, never
/// the call itself.
pub fn agent_approval_requested(
    agent_id: Uuid,
    approval_id: Uuid,
    secret_id: Option<Uuid>,
) -> Event {
    let mut attrs = Attrs::new().id(attr::REQUEST_ID, approval_id);
    if let Some(secret_id) = secret_id {
        attrs = attrs.id(attr::SECRET_ID, secret_id);
    }
    admin(
        kind::AGENT_APPROVAL_REQUESTED,
        Actor::Agent(agent_id),
        Target::Agent(agent_id),
        attrs,
    )
}

/// `agent.approval_decided` with what became of it (`decision`: `approved`, `denied` or `expired`), so the fan-out
/// tells the person who asked what happened, not what the row says later.
pub fn agent_approval_decided(
    actor: Actor,
    agent_id: Uuid,
    approval_id: Uuid,
    decision: &'static str,
) -> Event {
    admin(
        kind::AGENT_APPROVAL_DECIDED,
        actor,
        Target::Agent(agent_id),
        Attrs::new()
            .id(attr::REQUEST_ID, approval_id)
            .code(attr::DECISION, Code::new(decision)),
    )
}

/// `agent.approval_given`: one of the approvals a held call needs, which still waits for more.
pub fn agent_approval_given(actor: Actor, agent_id: Uuid, approval_id: Uuid) -> Event {
    admin(
        kind::AGENT_APPROVAL_GIVEN,
        actor,
        Target::Agent(agent_id),
        Attrs::new().id(attr::REQUEST_ID, approval_id),
    )
}
