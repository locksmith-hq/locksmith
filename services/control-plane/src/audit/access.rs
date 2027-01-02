//! Grants, access grants, requests, restrictions and share links.

use super::*;

/// `grant.created`: the agent, the secret, the mode and the expiry (Unix seconds), if any.
pub fn grant_created(
    actor: Actor,
    grant_id: Uuid,
    agent_id: Uuid,
    secret_id: Uuid,
    mode: Code,
    expires_at: Option<OffsetDateTime>,
) -> Event {
    let mut attrs = Attrs::new()
        .id(attr::AGENT_ID, agent_id)
        .id(attr::SECRET_ID, secret_id)
        .code(attr::MODE, mode);
    if let Some(t) = expires_at {
        attrs = attrs.int(attr::EXPIRES_AT, t.unix_timestamp());
    }
    admin(kind::GRANT_CREATED, actor, Target::Grant(grant_id), attrs)
}

/// `grant.created` for a grant on every secret of an environment, or of a project (no `environment_id`), new
/// secrets included. Mode `relay`.
pub fn scope_grant_created(
    actor: Actor,
    grant_id: Uuid,
    agent_id: Uuid,
    project_id: Uuid,
    environment_id: Option<Uuid>,
    expires_at: Option<OffsetDateTime>,
) -> Event {
    let mut attrs = Attrs::new()
        .id(attr::AGENT_ID, agent_id)
        .id(attr::PROJECT_ID, project_id);
    if let Some(e) = environment_id {
        attrs = attrs.id(attr::ENVIRONMENT_ID, e);
    }
    attrs = attrs.code(attr::MODE, Code::new("relay"));
    if let Some(t) = expires_at {
        attrs = attrs.int(attr::EXPIRES_AT, t.unix_timestamp());
    }
    admin(kind::GRANT_CREATED, actor, Target::Grant(grant_id), attrs)
}

/// `grant.revoked`.
pub fn grant_revoked(actor: Actor, grant_id: Uuid, agent_id: Uuid) -> Event {
    admin(
        kind::GRANT_REVOKED,
        actor,
        Target::Grant(grant_id),
        Attrs::new().id(attr::AGENT_ID, agent_id),
    )
}

fn production_access_attrs(project_id: Uuid, user: Option<Uuid>, group: Option<Uuid>) -> Attrs {
    let mut attrs = Attrs::new().id(attr::PROJECT_ID, project_id);
    if let Some(u) = user {
        attrs = attrs.id(attr::MEMBER_ID, u);
    }
    if let Some(g) = group {
        attrs = attrs.id(attr::GROUP_ID, g);
    }
    attrs
}

/// `production_access.given`: production access on a project for a member or a group (GP-2), and
/// its end (Unix seconds) when it has one. Never the reason text.
pub fn production_access_given(
    actor: Actor,
    org_id: Uuid,
    project_id: Uuid,
    user: Option<Uuid>,
    group: Option<Uuid>,
    expires_at: Option<OffsetDateTime>,
) -> Event {
    let mut attrs = production_access_attrs(project_id, user, group);
    if let Some(t) = expires_at {
        attrs = attrs.int(attr::EXPIRES_AT, t.unix_timestamp());
    }
    admin(
        kind::PRODUCTION_ACCESS_GIVEN,
        actor,
        Target::Org(org_id),
        attrs,
    )
}

/// `production_access.removed`.
pub fn production_access_removed(
    actor: Actor,
    org_id: Uuid,
    project_id: Uuid,
    user: Option<Uuid>,
    group: Option<Uuid>,
) -> Event {
    admin(
        kind::PRODUCTION_ACCESS_REMOVED,
        actor,
        Target::Org(org_id),
        production_access_attrs(project_id, user, group),
    )
}

/// What an access grant is about, for its ledger events. Never the reason text.
#[derive(Debug, Clone, Copy)]
pub struct AccessGrantFacts {
    pub grant_id: Uuid,
    pub project_id: Uuid,
    /// `None`: every environment of the project.
    pub environment_id: Option<Uuid>,
    pub secret_id: Option<Uuid>,
    pub user: Option<Uuid>,
    pub group: Option<Uuid>,
    pub can_write: bool,
    pub expires_at: Option<OffsetDateTime>,
}

fn access_grant(kind: Code, actor: Actor, f: &AccessGrantFacts) -> Event {
    let mut attrs = Attrs::new().id(attr::PROJECT_ID, f.project_id);
    if let Some(e) = f.environment_id {
        attrs = attrs.id(attr::ENVIRONMENT_ID, e);
    }
    if let Some(s) = f.secret_id {
        attrs = attrs.id(attr::SECRET_ID, s);
    }
    if let Some(u) = f.user {
        attrs = attrs.id(attr::MEMBER_ID, u);
    }
    if let Some(g) = f.group {
        attrs = attrs.id(attr::GROUP_ID, g);
    }
    let mode = if f.can_write {
        Code::new("use_and_write")
    } else {
        Code::new("use")
    };
    attrs = attrs.code(attr::MODE, mode);
    if let Some(t) = f.expires_at {
        attrs = attrs.int(attr::EXPIRES_AT, t.unix_timestamp());
    }
    admin(kind, actor, Target::Grant(f.grant_id), attrs)
}

/// `access_grant.given`: a key or an environment given to a member or a group (PK-1).
pub fn access_grant_given(actor: Actor, f: &AccessGrantFacts) -> Event {
    access_grant(kind::ACCESS_GRANT_GIVEN, actor, f)
}

/// `access_grant.changed`: renewed, or changed between use and use-and-write.
pub fn access_grant_changed(actor: Actor, f: &AccessGrantFacts) -> Event {
    access_grant(kind::ACCESS_GRANT_CHANGED, actor, f)
}

/// `access_grant.removed`.
pub fn access_grant_removed(actor: Actor, f: &AccessGrantFacts) -> Event {
    access_grant(kind::ACCESS_GRANT_REMOVED, actor, f)
}

/// What an access request event says besides what happened.
#[derive(Debug, Clone, Copy)]
pub struct AccessRequestFacts {
    pub request_id: Uuid,
    /// The project and environment of the secrets asked for; unset for an MCP server.
    pub project_id: Option<Uuid>,
    pub environment_id: Option<Uuid>,
    /// The MCP server asked for, when the workspace has it.
    pub server_id: Option<Uuid>,
    /// Who it is for.
    pub user: Option<Uuid>,
    /// The agent that asked.
    pub agent: Option<Uuid>,
}

fn access_request(
    kind: Code,
    actor: Actor,
    org_id: Uuid,
    f: &AccessRequestFacts,
    more: impl FnOnce(Attrs) -> Attrs,
) -> Event {
    let mut attrs = Attrs::new().id(attr::REQUEST_ID, f.request_id);
    for (key, id) in [
        (attr::PROJECT_ID, f.project_id),
        (attr::ENVIRONMENT_ID, f.environment_id),
        (attr::SERVER_ID, f.server_id),
    ] {
        if let Some(id) = id {
            attrs = attrs.id(key, id);
        }
    }
    if let Some(u) = f.user {
        attrs = attrs.id(attr::MEMBER_ID, u);
    }
    if let Some(a) = f.agent {
        attrs = attrs.id(attr::AGENT_ID, a);
    }
    admin(kind, actor, Target::Org(org_id), more(attrs))
}

/// `access_request.opened`: a user or an agent asked for access.
pub fn access_request_opened(actor: Actor, org_id: Uuid, f: &AccessRequestFacts) -> Event {
    access_request(kind::ACCESS_REQUEST_OPENED, actor, org_id, f, |a| a)
}

/// `access_request.sent`: an agent's user sent its request on.
pub fn access_request_sent(actor: Actor, org_id: Uuid, f: &AccessRequestFacts) -> Event {
    access_request(kind::ACCESS_REQUEST_SENT, actor, org_id, f, |a| a)
}

/// `access_request.decided`, with what became of it; `approved` is why that user may say yes and when the access ends.
pub fn access_request_decided(
    actor: Actor,
    org_id: Uuid,
    f: &AccessRequestFacts,
    decision: Code,
    approved: Option<(Code, OffsetDateTime)>,
) -> Event {
    access_request(kind::ACCESS_REQUEST_DECIDED, actor, org_id, f, |a| {
        let a = a.code(attr::DECISION, decision);
        match approved {
            Some((basis, ends)) => a
                .code(attr::BASIS, basis)
                .int(attr::EXPIRES_AT, ends.unix_timestamp()),
            None => a,
        }
    })
}

/// `access_request.ended`: its access was taken away before its time.
pub fn access_request_ended(actor: Actor, org_id: Uuid, f: &AccessRequestFacts) -> Event {
    access_request(kind::ACCESS_REQUEST_ENDED, actor, org_id, f, |a| a)
}

/// The same event for a grant that a yes to an access request made.
pub fn by_request(mut event: Event, request_id: Uuid) -> Event {
    event.attrs = event.attrs.id(attr::REQUEST_ID, request_id);
    event
}

/// The same event for a grant to one agent of the user, which it then names.
pub fn for_one_agent(mut event: Event, agent: Option<Uuid>) -> Event {
    if let Some(agent) = agent {
        event.attrs = event.attrs.id(attr::AGENT_ID, agent);
    }
    event
}

/// `restriction.changed`: a secret, or a whole environment, restricted or opened again (PK-3).
pub fn restriction_changed(
    actor: Actor,
    org_id: Uuid,
    project_id: Uuid,
    environment_id: Uuid,
    secret_id: Option<Uuid>,
    restricted: bool,
) -> Event {
    let mut attrs = Attrs::new()
        .id(attr::PROJECT_ID, project_id)
        .id(attr::ENVIRONMENT_ID, environment_id);
    let target = match secret_id {
        Some(s) => {
            attrs = attrs.id(attr::SECRET_ID, s);
            Target::Secret(s)
        }
        None => Target::Org(org_id),
    };
    let state = if restricted {
        Code::new("on")
    } else {
        Code::new("off")
    };
    admin(
        kind::RESTRICTION_CHANGED,
        actor,
        target,
        attrs.code(attr::ENABLED, state),
    )
}

/// What a share event records: the share and, for a saved secret, where it lives and which version.
#[derive(Debug, Clone, Copy)]
pub struct ShareFacts {
    pub org_id: Uuid,
    pub share_id: Uuid,
    /// `(project, environment, secret, version)` for a saved secret; `None` for a pasted value.
    pub saved: Option<(Uuid, Uuid, Uuid, i32)>,
    /// The project a pasted value was shared from, if any.
    pub project: Option<Uuid>,
}

fn share(kind: Code, actor: Actor, f: &ShareFacts, attrs: Attrs) -> Event {
    let mut attrs = attrs.id(attr::SHARE_ID, f.share_id);
    let target = match f.saved {
        Some((project, environment, secret, version)) => {
            attrs = attrs
                .id(attr::PROJECT_ID, project)
                .id(attr::ENVIRONMENT_ID, environment)
                .id(attr::SECRET_ID, secret)
                .int(attr::VERSION, i64::from(version));
            Target::Secret(secret)
        }
        None => {
            if let Some(project) = f.project {
                attrs = attrs.id(attr::PROJECT_ID, project);
            }
            Target::Org(f.org_id)
        }
    };
    admin(kind, actor, target, attrs)
}

/// `share.created`: a share link was made. Never the label, the link or its key.
/// A link with no expiration carries no `expires_at`.
pub fn share_created(actor: Actor, f: &ShareFacts, expires_at: Option<OffsetDateTime>) -> Event {
    let mut attrs = Attrs::new();
    if let Some(t) = expires_at {
        attrs = attrs.int(attr::EXPIRES_AT, t.unix_timestamp());
    }
    share(kind::SHARE_CREATED, actor, f, attrs)
}

/// `share.opened`: whoever holds the link opened it (a view was counted). The actor is the API: the person who
/// opened it is not known.
pub fn share_opened(f: &ShareFacts) -> Event {
    share(
        kind::SHARE_OPENED,
        Actor::Service(Code::new("control_plane")),
        f,
        Attrs::new(),
    )
}

/// `share.revoked`.
pub fn share_revoked(actor: Actor, f: &ShareFacts) -> Event {
    share(kind::SHARE_REVOKED, actor, f, Attrs::new())
}
