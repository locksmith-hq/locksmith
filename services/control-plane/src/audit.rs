//! Appending to the audit ledger from request code (S5 design decisions 1, 2 and 5).
//!
//! Every append runs inside the caller's [`crate::db::Database::with_org`] transaction through
//! `ls_audit::pg::append_in_tx`, so an admin change and its audit event commit or roll back
//! together. Events are built only from `ls_audit`'s allow-listed types ([`Code`], [`Actor`],
//! [`Target`], ids, integers, validated hosts): no string from a request reaches the ledger.

use ls_agent_token::limits::{Effect, GitAccess, Limits, McpAccess};
use ls_audit::pg::{Appended, append_in_tx};
use ls_audit::{Actor, Attrs, Code, Event, Host, Target, Text, attr, kind, outcome};
use time::OffsetDateTime;
use tracing::Instrument;
use uuid::Uuid;

use crate::api_keys::{KeyOwner, Through};
use crate::db::sql::{self, PgConnection};

/// The actor of admin requests while the org binding is the dev-only header: it names no user.
/// T1 replaces this with `Actor::User` from the verified session.
pub const DEV_AUTH_ACTOR: Actor = Actor::Service(Code::new("dev_auth"));
/// The actor of a scheduled KMS key rotation, which no person started.
pub const KMS_ROTATION_ACTOR: Actor = Actor::Service(Code::new("kms_rotation"));
/// The actor that places and lifts the workspace hold for the monthly KMS operations limit.
pub const KMS_LIMIT_ACTOR: Actor = Actor::Service(Code::new("kms_limit"));

/// Append `event` to `user`'s own account log (migration 0122, decision WA-2) inside the caller's transaction, which
/// must have the account bound ([`crate::db::Database::with_account`] or [`crate::db::bind_account`]). Holds the
/// account's head row lock until that transaction ends.
pub async fn append_account(
    c: &mut PgConnection,
    user: Uuid,
    event: &Event,
) -> Result<Appended, sql::Error> {
    let span = tracing::info_span!(
        "audit.append_account",
        audit.kind = event.kind.as_str(),
        audit.outcome = event.outcome.as_str(),
    );
    let flow = span.in_scope(|| ls_flows::catalog::AUDIT_APPEND.start());
    match ls_audit::pg::append_account_in_tx(c, user, event)
        .instrument(flow.span().clone())
        .instrument(span)
        .await
    {
        Ok(a) => {
            flow.ok();
            crate::live::note_account_event(user, event.kind);
            Ok(a)
        }
        Err(e) => {
            crate::flows::fail_sql(&flow, &e);
            Err(e)
        }
    }
}

/// Append `event` to `org_id`'s chain inside the caller's transaction (already bound to
/// `org_id`). Holds the org's head row lock until that transaction ends.
pub async fn append(
    c: &mut PgConnection,
    org_id: Uuid,
    event: &Event,
) -> Result<Appended, sql::Error> {
    let span = tracing::info_span!(
        "audit.append",
        org_id = %org_id,
        audit.kind = event.kind.as_str(),
        audit.outcome = event.outcome.as_str(),
        audit.seq = tracing::field::Empty,
    );
    // audit.append (ls-flows): every failed append alerts.
    let flow = span.in_scope(|| ls_flows::catalog::AUDIT_APPEND.start());
    // Done with an API key, or by a service account that signed in: the event says with which key or through which trust.
    let through = crate::api_keys::in_use().map(|through| {
        let mut event = event.clone();
        event.attrs = match through {
            Through::Key(id) => event.attrs.id(attr::VIA_KEY_ID, id),
            Through::Trust(id) => event.attrs.id(attr::VIA_TRUST_ID, id),
        };
        event
    });
    let appended = match append_in_tx(c, org_id, through.as_ref().unwrap_or(event))
        .instrument(flow.span().clone())
        .instrument(span.clone())
        .await
    {
        Ok(a) => {
            flow.ok();
            a
        }
        Err(e) => {
            crate::flows::fail_sql(&flow, &e);
            return Err(e);
        }
    };
    // u64 seq as i64 for OTel (exported as an int); seqs stay far below i64::MAX.
    span.record("audit.seq", i64::try_from(appended.seq).unwrap_or(i64::MAX));
    crate::live::note_event(org_id, event.kind);
    Ok(appended)
}

pub use ls_audit::pg::Once;

/// Idempotent outcome append (`relay.outcome`, or `mcp.upstream_outcome`; shared with the core service: `ls_audit::pg`).
pub async fn append_outcome_once(
    c: &mut PgConnection,
    org_id: Uuid,
    attempt_id: Uuid,
    event: &Event,
) -> Result<Once, sql::Error> {
    ls_audit::pg::append_outcome_once(c, org_id, attempt_id, event).await
}

fn admin(kind: Code, actor: Actor, target: Target, attrs: Attrs) -> Event {
    Event {
        kind,
        actor,
        target: Some(target),
        outcome: outcome::OK,
        attrs,
    }
}

/// A team org event (`org.created`, `org.renamed`, `org.deleted`): the person and the org, and
/// nothing else. An org's name never goes to the ledger.
fn org(kind: Code, user: Uuid, org_id: Uuid) -> Event {
    admin(kind, Actor::User(user), Target::Org(org_id), Attrs::new())
}

/// `member.permission_refused`: `user` asked for a change that needs a permission they do not hold. The permission's key
/// and nothing of the request.
pub fn permission_refused(user: Uuid, org_id: Uuid, permission: crate::authz::Permission) -> Event {
    let attrs = match Code::try_new(permission.key()) {
        Ok(key) => Attrs::new().code(attr::PERMISSION, key),
        // Every key has the shape of a code (tested); one that has not is left out, not the event.
        Err(_) => Attrs::new(),
    };
    Event {
        outcome: outcome::DENIED,
        ..admin(
            kind::MEMBER_PERMISSION_REFUSED,
            Actor::User(user),
            Target::Org(org_id),
            attrs,
        )
    }
}

/// `org.created`: a signed-in person created a team org and owns it.
pub fn org_created(user: Uuid, org_id: Uuid) -> Event {
    org(kind::ORG_CREATED, user, org_id)
}

/// `org.renamed`.
pub fn org_renamed(user: Uuid, org_id: Uuid) -> Event {
    org(kind::ORG_RENAMED, user, org_id)
}

/// `org.deleted`: the org was marked deleted (its rows stay until the retention purge).
pub fn org_deleted(by: Actor, org_id: Uuid) -> Event {
    admin(kind::ORG_DELETED, by, Target::Org(org_id), Attrs::new())
}

/// `project.created`: the project's id, never its name.
pub fn project_created(actor: Actor, org_id: Uuid, project_id: Uuid) -> Event {
    admin(
        kind::PROJECT_CREATED,
        actor,
        Target::Org(org_id),
        Attrs::new().id(attr::PROJECT_ID, project_id),
    )
}

/// `project.renamed`: the project's id, never its name.
pub fn project_renamed(actor: Actor, org_id: Uuid, project_id: Uuid) -> Event {
    admin(
        kind::PROJECT_RENAMED,
        actor,
        Target::Org(org_id),
        Attrs::new().id(attr::PROJECT_ID, project_id),
    )
}

/// `project.deleted`: the project's id, never its name.
pub fn project_deleted(actor: Actor, org_id: Uuid, project_id: Uuid) -> Event {
    admin(
        kind::PROJECT_DELETED,
        actor,
        Target::Org(org_id),
        Attrs::new().id(attr::PROJECT_ID, project_id),
    )
}

/// `project.restore_previewed`: the project, the moment (Unix seconds) and how many changes a restore would make.
pub fn project_restore_previewed(
    actor: Actor,
    org_id: Uuid,
    project_id: Uuid,
    restore_at: i64,
    changes: i64,
) -> Event {
    admin(
        kind::PROJECT_RESTORE_PREVIEWED,
        actor,
        Target::Org(org_id),
        Attrs::new()
            .id(attr::PROJECT_ID, project_id)
            .int(attr::RESTORE_AT, restore_at)
            .int(attr::CHANGES, changes),
    )
}

/// `project.restored`: the project, the restore's id, the moment (Unix seconds) and how many changes it made.
pub fn project_restored(
    actor: Actor,
    org_id: Uuid,
    project_id: Uuid,
    restore_id: Uuid,
    restore_at: i64,
    changes: i64,
) -> Event {
    admin(
        kind::PROJECT_RESTORED,
        actor,
        Target::Org(org_id),
        Attrs::new()
            .id(attr::PROJECT_ID, project_id)
            .id(attr::RESTORE_ID, restore_id)
            .int(attr::RESTORE_AT, restore_at)
            .int(attr::CHANGES, changes),
    )
}

/// `environment.created`, `environment.changed` or `environment.deleted` (`kind`): the project and environment ids,
/// and the production tag when it was set or changed. Never the environment's name.
pub fn environment_event(
    kind: Code,
    actor: Actor,
    org_id: Uuid,
    project_id: Uuid,
    environment_id: Uuid,
    production: Option<bool>,
) -> Event {
    let mut attrs = Attrs::new()
        .id(attr::PROJECT_ID, project_id)
        .id(attr::ENVIRONMENT_ID, environment_id);
    if let Some(on) = production {
        attrs = attrs.code(attr::PRODUCTION, Code::new(if on { "on" } else { "off" }));
    }
    admin(kind, actor, Target::Org(org_id), attrs)
}

/// `environment.changed`: whether changes to its secrets wait for approval was turned on or off.
pub fn environment_approval_set(
    actor: Actor,
    org_id: Uuid,
    project_id: Uuid,
    environment_id: Uuid,
    on: bool,
) -> Event {
    admin(
        kind::ENVIRONMENT_CHANGED,
        actor,
        Target::Org(org_id),
        Attrs::new()
            .id(attr::PROJECT_ID, project_id)
            .id(attr::ENVIRONMENT_ID, environment_id)
            .code(
                attr::REQUIRE_APPROVAL,
                Code::new(if on { "on" } else { "off" }),
            ),
    )
}

/// `environment.changed`: who approves the changes to its secrets was chosen anew. Never who: the setting says it.
pub fn environment_approvers_set(
    actor: Actor,
    org_id: Uuid,
    project_id: Uuid,
    environment_id: Uuid,
) -> Event {
    admin(
        kind::ENVIRONMENT_CHANGED,
        actor,
        Target::Org(org_id),
        Attrs::new()
            .id(attr::PROJECT_ID, project_id)
            .id(attr::ENVIRONMENT_ID, environment_id)
            .code(attr::CHANGE, Code::new("approvers")),
    )
}

/// `environment.changed`: who approves agents' calls with its secrets was chosen anew. Never who: the setting says it.
pub fn environment_agent_approvers_set(
    actor: Actor,
    org_id: Uuid,
    project_id: Uuid,
    environment_id: Uuid,
) -> Event {
    admin(
        kind::ENVIRONMENT_CHANGED,
        actor,
        Target::Org(org_id),
        Attrs::new()
            .id(attr::PROJECT_ID, project_id)
            .id(attr::ENVIRONMENT_ID, environment_id)
            .code(attr::CHANGE, Code::new("agent_approvers")),
    )
}

/// `environment.changed`: the approvals that changes to its secrets need were set anew. Never who gives them: the setting
/// says it.
pub fn environment_approval_policy_set(
    actor: Actor,
    org_id: Uuid,
    project_id: Uuid,
    environment_id: Uuid,
) -> Event {
    admin(
        kind::ENVIRONMENT_CHANGED,
        actor,
        Target::Org(org_id),
        Attrs::new()
            .id(attr::PROJECT_ID, project_id)
            .id(attr::ENVIRONMENT_ID, environment_id)
            .code(attr::CHANGE, Code::new("approval_policy")),
    )
}

/// `environment.changed`: which of its differences from the project's other environments are on purpose. Never a name.
pub fn environment_comparison_set(
    actor: Actor,
    org_id: Uuid,
    project_id: Uuid,
    environment_id: Uuid,
) -> Event {
    admin(
        kind::ENVIRONMENT_CHANGED,
        actor,
        Target::Org(org_id),
        Attrs::new()
            .id(attr::PROJECT_ID, project_id)
            .id(attr::ENVIRONMENT_ID, environment_id)
            .code(attr::CHANGE, Code::new("comparison")),
    )
}

/// `environment.changed`: what agents may do without asking with its secrets was set or taken off, and what it says now.
pub fn environment_agent_limits_set(
    actor: Actor,
    org_id: Uuid,
    project_id: Uuid,
    environment_id: Uuid,
    limits: Option<&Limits>,
) -> Event {
    let attrs = Attrs::new()
        .id(attr::PROJECT_ID, project_id)
        .id(attr::ENVIRONMENT_ID, environment_id)
        .code(attr::CHANGE, Code::new("agent_limits"));
    admin(
        kind::ENVIRONMENT_CHANGED,
        actor,
        Target::Org(org_id),
        limits_attrs(attrs, limits),
    )
}

/// `secret.change_requested`: a change to a secret waits for another user (`change`: `value`, `restore`, `rename` or
/// `delete`). Never a name or anything of the value.
pub fn secret_change_requested(
    actor: Actor,
    secret_id: Uuid,
    change_id: Uuid,
    change: Code,
) -> Event {
    admin(
        kind::SECRET_CHANGE_REQUESTED,
        actor,
        Target::Secret(secret_id),
        Attrs::new()
            .id(attr::REQUEST_ID, change_id)
            .code(attr::CHANGE, change),
    )
}

/// `secret.change_decided`, with what became of the change (`decision`: `approved`, `denied`, `withdrawn`, `expired` or
/// `outdated`). An approved one is followed by the change's own event, in the name of the user who asked.
pub fn secret_change_decided(
    actor: Actor,
    secret_id: Uuid,
    change_id: Uuid,
    change: Code,
    decision: Code,
) -> Event {
    admin(
        kind::SECRET_CHANGE_DECIDED,
        actor,
        Target::Secret(secret_id),
        Attrs::new()
            .id(attr::REQUEST_ID, change_id)
            .code(attr::CHANGE, change)
            .code(attr::DECISION, decision),
    )
}

/// `secret.change_approval_given`: one of the approvals a waiting change needs. `then` is what follows: `next_step`,
/// `more_needed` or `last`.
pub fn secret_change_approval_given(
    actor: Actor,
    secret_id: Uuid,
    change_id: Uuid,
    change: Code,
    then: Code,
) -> Event {
    admin(
        kind::SECRET_CHANGE_APPROVAL_GIVEN,
        actor,
        Target::Secret(secret_id),
        Attrs::new()
            .id(attr::REQUEST_ID, change_id)
            .code(attr::CHANGE, change)
            .code(attr::DECISION, then),
    )
}

/// `secret.change_bypassed`: the user who asked applies their change without the approvals it needs.
pub fn secret_change_bypassed(
    actor: Actor,
    secret_id: Uuid,
    change_id: Uuid,
    change: Code,
) -> Event {
    admin(
        kind::SECRET_CHANGE_BYPASSED,
        actor,
        Target::Secret(secret_id),
        Attrs::new()
            .id(attr::REQUEST_ID, change_id)
            .code(attr::CHANGE, change),
    )
}

/// A member or invite event: the person acting, the org, and ids and the role in `attrs`. Never
/// an email address.
fn membership(kind: Code, user: Uuid, org_id: Uuid, attrs: Attrs) -> Event {
    admin(kind, Actor::User(user), Target::Org(org_id), attrs)
}

/// `member.invited`.
pub fn member_invited(user: Uuid, org_id: Uuid, invite_id: Uuid, role: ls_audit::Text) -> Event {
    let attrs = Attrs::new()
        .id(attr::INVITE_ID, invite_id)
        .text(attr::ROLE, role);
    membership(kind::MEMBER_INVITED, user, org_id, attrs)
}

/// `invite.accepted`: the accepting person is both the actor and the new member.
pub fn invite_accepted(user: Uuid, org_id: Uuid, invite_id: Uuid, role: ls_audit::Text) -> Event {
    let attrs = Attrs::new()
        .id(attr::INVITE_ID, invite_id)
        .id(attr::MEMBER_ID, user)
        .text(attr::ROLE, role);
    membership(kind::INVITE_ACCEPTED, user, org_id, attrs)
}

/// `invite.revoked`.
pub fn invite_revoked(user: Uuid, org_id: Uuid, invite_id: Uuid) -> Event {
    let attrs = Attrs::new().id(attr::INVITE_ID, invite_id);
    membership(kind::INVITE_REVOKED, user, org_id, attrs)
}

/// `member.role_changed`.
pub fn member_role_changed(user: Uuid, org_id: Uuid, member: Uuid, role: ls_audit::Text) -> Event {
    let attrs = Attrs::new()
        .id(attr::MEMBER_ID, member)
        .text(attr::ROLE, role);
    membership(kind::MEMBER_ROLE_CHANGED, user, org_id, attrs)
}

/// `member.role_changed`, for an owner a private build let someone outside the workspace appoint. `reason` is what they
/// wrote; it is also what tells this event from a change made in the workspace, so admins hear of it with the owners.
pub fn owner_appointed(
    user: Uuid,
    org_id: Uuid,
    member: Uuid,
    role: ls_audit::Text,
    reason: ls_audit::Text,
) -> Event {
    let changed = member_role_changed(user, org_id, member, role);
    Event {
        attrs: changed.attrs.clone().text(attr::REASON, reason),
        ..changed
    }
}

/// `member.removed`.
pub fn member_removed(user: Uuid, org_id: Uuid, member: Uuid) -> Event {
    let attrs = Attrs::new().id(attr::MEMBER_ID, member);
    membership(kind::MEMBER_REMOVED, user, org_id, attrs)
}

/// `member.left`: the person removed their own membership.
pub fn member_left(user: Uuid, org_id: Uuid) -> Event {
    let attrs = Attrs::new().id(attr::MEMBER_ID, user);
    membership(kind::MEMBER_LEFT, user, org_id, attrs)
}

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

/// `secret.version_created`: who saved which version of a secret. Ids and the version number
/// only, never the material.
pub fn secret_version_created(actor: Actor, secret_id: Uuid, version: u32) -> Event {
    admin(
        kind::SECRET_VERSION_CREATED,
        actor,
        Target::Secret(secret_id),
        Attrs::new().int(attr::VERSION, i64::from(version)),
    )
}

/// `secret.created`: who created which secret, and where. Ids only; never its name.
pub fn secret_created(
    actor: Actor,
    project_id: Uuid,
    environment_id: Uuid,
    secret_id: Uuid,
) -> Event {
    admin(
        kind::SECRET_CREATED,
        actor,
        Target::Secret(secret_id),
        Attrs::new()
            .id(attr::PROJECT_ID, project_id)
            .id(attr::ENVIRONMENT_ID, environment_id),
    )
}

/// `secret.renamed`: ids only, never the old or the new name.
pub fn secret_renamed(
    actor: Actor,
    project_id: Uuid,
    environment_id: Uuid,
    secret_id: Uuid,
) -> Event {
    admin(
        kind::SECRET_RENAMED,
        actor,
        Target::Secret(secret_id),
        Attrs::new()
            .id(attr::PROJECT_ID, project_id)
            .id(attr::ENVIRONMENT_ID, environment_id),
    )
}

/// `secret.version_created` for a restore: who brought an older version's value back as `version`. Ids and
/// version numbers only, never the material.
pub fn secret_version_restored(actor: Actor, secret_id: Uuid, version: u32, from: u32) -> Event {
    admin(
        kind::SECRET_VERSION_CREATED,
        actor,
        Target::Secret(secret_id),
        Attrs::new()
            .int(attr::VERSION, i64::from(version))
            .int(attr::RESTORED_FROM, i64::from(from)),
    )
}

/// `secret.version_created` by a copy: version `from` of `source` brought into `secret_id` as `version` (restore
/// into a new project). Ids and numbers only.
pub fn secret_version_copied(
    actor: Actor,
    secret_id: Uuid,
    version: u32,
    source: Uuid,
    from: u32,
) -> Event {
    admin(
        kind::SECRET_VERSION_CREATED,
        actor,
        Target::Secret(secret_id),
        Attrs::new()
            .int(attr::VERSION, i64::from(version))
            .id(attr::COPIED_FROM, source)
            .int(attr::RESTORED_FROM, i64::from(from)),
    )
}

/// `secret.deleted`: who deleted which secret, and where it was. Ids only.
pub fn secret_deleted(
    actor: Actor,
    project_id: Uuid,
    environment_id: Uuid,
    secret_id: Uuid,
) -> Event {
    admin(
        kind::SECRET_DELETED,
        actor,
        Target::Secret(secret_id),
        Attrs::new()
            .id(attr::PROJECT_ID, project_id)
            .id(attr::ENVIRONMENT_ID, environment_id),
    )
}

/// A gateway binding change (`binding.created`, `binding.updated`, `binding.deleted`): the org,
/// with the binding's id, its kind and the secret it binds. Never the origin, header or template.
pub fn binding_changed(
    kind: Code,
    actor: Actor,
    org_id: Uuid,
    binding_id: Uuid,
    binding_kind: ls_audit::Text,
    secret_id: Option<Uuid>,
) -> Event {
    let mut attrs = Attrs::new()
        .id(attr::BINDING_ID, binding_id)
        .text(attr::BINDING_KIND, binding_kind);
    if let Some(secret_id) = secret_id {
        attrs = attrs.id(attr::SECRET_ID, secret_id);
    }
    admin(kind, actor, Target::Org(org_id), attrs)
}

/// `binding.tested`: the gateway signed in to a database with its saved password. `reason` when it did not get in.
pub fn binding_tested(
    actor: Actor,
    org_id: Uuid,
    binding_id: Uuid,
    secret_id: Uuid,
    reason: Option<ls_audit::Text>,
) -> Event {
    let failed = reason.is_some();
    let mut attrs = Attrs::new()
        .id(attr::BINDING_ID, binding_id)
        .id(attr::SECRET_ID, secret_id);
    if let Some(r) = reason {
        attrs = attrs.text(attr::REASON, r);
    }
    Event {
        kind: kind::BINDING_TESTED,
        actor,
        target: Some(Target::Org(org_id)),
        outcome: if failed { outcome::ERROR } else { outcome::OK },
        attrs,
    }
}

/// An MCP server change (`mcp.server_added`, `mcp.server_changed`, `mcp.server_removed`,
/// `mcp.steward_changed`): the org and the server's id. Never its URL, header or template.
pub fn mcp_server_changed(kind: Code, actor: Actor, org_id: Uuid, server_id: Uuid) -> Event {
    admin(
        kind,
        actor,
        Target::Org(org_id),
        Attrs::new().id(attr::SERVER_ID, server_id),
    )
}

/// `mcp.server_checked`: the gateway tried a server with its credential. `reason` when it failed.
pub fn mcp_server_checked(
    actor: Actor,
    org_id: Uuid,
    secret_id: Option<Uuid>,
    server_id: Option<Uuid>,
    reason: Option<ls_audit::Text>,
) -> Event {
    let mut attrs = Attrs::new();
    if let Some(id) = secret_id {
        attrs = attrs.id(attr::SECRET_ID, id);
    }
    if let Some(id) = server_id {
        attrs = attrs.id(attr::SERVER_ID, id);
    }
    let failed = reason.is_some();
    if let Some(r) = reason {
        attrs = attrs.text(attr::REASON, r);
    }
    Event {
        kind: kind::MCP_SERVER_CHECKED,
        actor,
        target: Some(Target::Org(org_id)),
        outcome: if failed { outcome::ERROR } else { outcome::OK },
        attrs,
    }
}

/// `mcp.server_needs_attention`: a server stopped working because its secret was deleted.
pub fn mcp_server_secret_deleted(
    actor: Actor,
    org_id: Uuid,
    server_id: Uuid,
    secret_id: Uuid,
) -> Event {
    Event {
        kind: kind::MCP_SERVER_NEEDS_ATTENTION,
        actor,
        target: Some(Target::Org(org_id)),
        outcome: outcome::OK,
        attrs: Attrs::new()
            .id(attr::SERVER_ID, server_id)
            .id(attr::SECRET_ID, secret_id)
            .text(
                attr::REASON,
                Text::parse("secret_deleted").expect("a fixed reason"),
            ),
    }
}

/// An authorized hub app (`mcp.connection_authorized`, `_changed`, `_removed`, `_token_reused`): the
/// org and the connection's id. Never a token, code or the app's redirect.
pub fn mcp_connection(kind: Code, actor: Actor, org_id: Uuid, connection_id: Uuid) -> Event {
    admin(
        kind,
        actor,
        Target::Org(org_id),
        Attrs::new().id(attr::CONNECTION_ID, connection_id),
    )
}

/// A change by an authorized hub app that waits for a person (`mcp.call_held`), their decision (`mcp.call_approved`,
/// `mcp.call_denied`), or its end without one (`mcp.call_expired`): the org, the approval's id as `request_id`, the
/// connection and the tool. Never the call's arguments.
pub fn mcp_call_approval(
    kind: Code,
    actor: Actor,
    org_id: Uuid,
    approval_id: Uuid,
    connection_id: Uuid,
    tool: &str,
) -> Event {
    admin(
        kind,
        actor,
        Target::Org(org_id),
        Attrs::new()
            .id(attr::REQUEST_ID, approval_id)
            .id(attr::CONNECTION_ID, connection_id)
            .code(
                attr::TOOL,
                ls_mcp_server::access::HUB_TOOL_ACCESS
                    .iter()
                    .find(|(n, _, _)| *n == tool)
                    .and_then(|(n, _, _)| Code::try_new(n).ok())
                    .unwrap_or(Code::new("unknown")),
            ),
    )
}

/// `mcp.server_needs_attention`: agents with access kept failing to reach the server, so it is disconnected.
pub fn mcp_server_disconnected(actor: Actor, org_id: Uuid, server_id: Uuid) -> Event {
    mcp_server_needs_attention(actor, org_id, server_id, "disconnected")
}

/// `mcp.server_needs_attention` with why (`reason`): `disconnected` (agents could not reach it),
/// `credential_refused` (it refused the credential Locksmith holds for it: its own sign-in ended at its vendor) or
/// `skill_withheld` (a skill file held that credential, so the gateway withheld it).
pub fn mcp_server_needs_attention(
    actor: Actor,
    org_id: Uuid,
    server_id: Uuid,
    reason: &'static str,
) -> Event {
    Event {
        kind: kind::MCP_SERVER_NEEDS_ATTENTION,
        actor,
        target: Some(Target::Org(org_id)),
        outcome: outcome::OK,
        attrs: Attrs::new()
            .id(attr::SERVER_ID, server_id)
            .text(attr::REASON, Text::parse(reason).expect("a fixed reason")),
    }
}

/// The server at `slug` whose owners and admins are due to be told that one of its skill files held its stored
/// credential and was withheld: at most once a day per server (`skill_alerted_at`, migration 0148). The caller then
/// appends [`mcp_server_needs_attention`] (reason `skill_withheld`) for it.
///
/// Call it before any [`append`] in the transaction: every path locks `mcp_servers` first and the org's audit head
/// second, so two of them never wait on each other.
pub async fn claim_skill_alert(
    c: &mut PgConnection,
    org_id: Uuid,
    slug: &str,
) -> Result<Option<Uuid>, sql::Error> {
    sql::query_scalar(
        "UPDATE mcp_servers SET skill_alerted_at = now() WHERE org_id = $1 AND slug = $2 \
         AND (skill_alerted_at IS NULL OR skill_alerted_at < now() - interval '1 day') RETURNING id",
    )
    .bind(org_id)
    .bind(slug)
    .fetch_optional(&mut *c)
    .await
}

/// `mcp.server_reconnected`: a disconnected server works again.
pub fn mcp_server_reconnected(actor: Actor, org_id: Uuid, server_id: Uuid) -> Event {
    Event {
        kind: kind::MCP_SERVER_RECONNECTED,
        actor,
        target: Some(Target::Org(org_id)),
        outcome: outcome::OK,
        attrs: Attrs::new().id(attr::SERVER_ID, server_id),
    }
}

/// Writes `mcp.server_needs_attention` (reason `disconnected`) when the server went from connected to disconnected and
/// `mcp.server_reconnected` when it came back, from its `disconnected_at` before and after a write. The caller holds
/// the server's row lock and read `before` under it. A server that keeps dropping out is told about at most once every
/// six hours (`disconnect_alerted_at`, migration 0095), and its reconnect only when that disconnect was told.
pub async fn mcp_server_link_changed(
    c: &mut PgConnection,
    actor: Actor,
    org_id: Uuid,
    server_id: Uuid,
    before: Option<OffsetDateTime>,
    after: Option<OffsetDateTime>,
) -> Result<(), sql::Error> {
    let event = match (before, after) {
        (None, Some(_)) => {
            let told = sql::query(
                "UPDATE mcp_servers SET disconnect_alerted_at = now() WHERE id = $1 \
                 AND (disconnect_alerted_at IS NULL OR disconnect_alerted_at < now() - interval '6 hours')",
            )
            .bind(server_id)
            .execute(&mut *c)
            .await?;
            if told.rows_affected() == 0 {
                return Ok(());
            }
            // A server that refuses its own credential is reachable: its sign-in at its vendor ended.
            let outcome: Option<String> =
                sql::query_scalar("SELECT check_outcome FROM mcp_servers WHERE id = $1")
                    .bind(server_id)
                    .fetch_optional(&mut *c)
                    .await?
                    .flatten();
            match outcome.as_deref() {
                Some("upstream_unauthorized" | "upstream_oauth_required") => {
                    mcp_server_needs_attention(actor, org_id, server_id, "credential_refused")
                }
                _ => mcp_server_disconnected(actor, org_id, server_id),
            }
        }
        (Some(since), None) => {
            let told: Option<bool> = sql::query_scalar(
                "SELECT disconnect_alerted_at >= $2 FROM mcp_servers WHERE id = $1",
            )
            .bind(server_id)
            .bind(since)
            .fetch_optional(&mut *c)
            .await?
            .flatten();
            if told != Some(true) {
                return Ok(());
            }
            mcp_server_reconnected(actor, org_id, server_id)
        }
        _ => return Ok(()),
    };
    append(c, org_id, &event).await?;
    Ok(())
}

/// `mcp.tool_reviewed`: who set which tool's risk.
pub fn mcp_tool_reviewed(
    actor: Actor,
    org_id: Uuid,
    server_id: Uuid,
    tool: ls_audit::Text,
    risk: ls_audit::Text,
) -> Event {
    admin(
        kind::MCP_TOOL_REVIEWED,
        actor,
        Target::Org(org_id),
        Attrs::new()
            .id(attr::SERVER_ID, server_id)
            .text(attr::TOOL, tool)
            .text(attr::RISK, risk),
    )
}

/// An access rule added or removed (`mcp.rule_added`, `mcp.rule_removed`): the server, the rule,
/// whom it is for and its effect.
pub fn mcp_rule_changed(
    kind: Code,
    actor: Actor,
    org_id: Uuid,
    server_id: Uuid,
    rule_id: Uuid,
    subject: ls_audit::Text,
    effect: ls_audit::Text,
) -> Event {
    admin(
        kind,
        actor,
        Target::Org(org_id),
        Attrs::new()
            .id(attr::SERVER_ID, server_id)
            .id(attr::RULE_ID, rule_id)
            .text(attr::SUBJECT, subject)
            .text(attr::EFFECT, effect),
    )
}

/// A request opened or decided (`mcp.request_opened`, `mcp.request_decided`): the request, and
/// the server when it names one.
pub fn mcp_request_changed(
    kind: Code,
    actor: Actor,
    org_id: Uuid,
    request_id: Uuid,
    server_id: Option<Uuid>,
) -> Event {
    let mut attrs = Attrs::new().id(attr::REQUEST_ID, request_id);
    if let Some(server_id) = server_id {
        attrs = attrs.id(attr::SERVER_ID, server_id);
    }
    admin(kind, actor, Target::Org(org_id), attrs)
}

/// `mcp.request_decided` with what became of the request (`decision`: `approved`, `denied`, `withdrawn`,
/// `expired` or `connected`), so the fan-out tells the people who asked what happened, not what the row says later.
pub fn mcp_request_decided(
    actor: Actor,
    org_id: Uuid,
    request_id: Uuid,
    server_id: Option<Uuid>,
    decision: &'static str,
) -> Event {
    let mut attrs = Attrs::new()
        .id(attr::REQUEST_ID, request_id)
        .code(attr::DECISION, ls_audit::Code::new(decision));
    if let Some(server_id) = server_id {
        attrs = attrs.id(attr::SERVER_ID, server_id);
    }
    admin(kind::MCP_REQUEST_DECIDED, actor, Target::Org(org_id), attrs)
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

/// An event about a key: on the workspace for a user's, on the account for a service account's.
fn api_key(
    kind: Code,
    actor: Actor,
    org_id: Uuid,
    owner: KeyOwner,
    key: Uuid,
    attrs: Attrs,
) -> Event {
    let target = match owner {
        KeyOwner::User(_) => Target::Org(org_id),
        KeyOwner::ServiceAccount(id) => Target::ServiceAccount(id),
    };
    admin(kind, actor, target, attrs.id(attr::API_KEY_ID, key))
}

/// The user a key event is about; a service account is its target already.
fn key_member(owner: KeyOwner) -> Attrs {
    match owner {
        KeyOwner::User(id) => Attrs::new().id(attr::MEMBER_ID, id),
        KeyOwner::ServiceAccount(_) => Attrs::new(),
    }
}

/// `api_key.created`: a user made an API key, for themselves or for a service account. Never its name.
pub fn api_key_created(
    actor: Actor,
    org_id: Uuid,
    owner: KeyOwner,
    key: Uuid,
    ends: OffsetDateTime,
    reads_production: bool,
) -> Event {
    let mut attrs = Attrs::new().int(attr::EXPIRES_AT, ends.unix_timestamp());
    if reads_production {
        attrs = attrs.code(attr::MODE, Code::new("reads_production"));
    }
    api_key(kind::API_KEY_CREATED, actor, org_id, owner, key, attrs)
}

/// `api_key.replaced`: `new` took the place of `old`.
pub fn api_key_replaced(
    actor: Actor,
    org_id: Uuid,
    owner: KeyOwner,
    old: Uuid,
    new: Uuid,
) -> Event {
    let attrs = Attrs::new().id(attr::NEW_API_KEY_ID, new);
    api_key(kind::API_KEY_REPLACED, actor, org_id, owner, old, attrs)
}

/// `api_key.revoked`: `owner`'s key was ended by them, or by whoever manages keys.
pub fn api_key_revoked(actor: Actor, org_id: Uuid, owner: KeyOwner, key: Uuid) -> Event {
    let attrs = key_member(owner);
    api_key(kind::API_KEY_REVOKED, actor, org_id, owner, key, attrs)
}

/// `api_key.reported`: somebody who found `owner`'s key ended it. Who is not known.
pub fn api_key_reported(org_id: Uuid, owner: KeyOwner, key: Uuid) -> Event {
    let actor = Actor::Service(ls_audit::service::CONTROL_PLANE);
    let attrs = key_member(owner);
    api_key(kind::API_KEY_REPORTED, actor, org_id, owner, key, attrs)
}

/// `api_key.shortened`: `member`'s key now ends in `days_left` days, because the workspace's limit became shorter.
pub fn api_key_shortened(
    actor: Actor,
    org_id: Uuid,
    key: Uuid,
    member: Uuid,
    days_left: i64,
) -> Event {
    let owner = KeyOwner::User(member);
    let attrs = key_member(owner).int(attr::DAYS_LEFT, days_left);
    api_key(kind::API_KEY_SHORTENED, actor, org_id, owner, key, attrs)
}

/// `api_key.ending`: `owner`'s key ends in `days_left` days.
pub fn api_key_ending(org_id: Uuid, owner: KeyOwner, key: Uuid, days_left: i64) -> Event {
    let actor = Actor::Service(ls_audit::service::CONTROL_PLANE);
    let attrs = key_member(owner).int(attr::DAYS_LEFT, days_left);
    api_key(kind::API_KEY_ENDING, actor, org_id, owner, key, attrs)
}

/// `api_key.settings_changed`: whether users may have API keys, and the longest a new one lasts.
pub fn api_key_settings_changed(actor: Actor, org_id: Uuid, on: bool, days: i64) -> Event {
    admin(
        kind::API_KEY_SETTINGS_CHANGED,
        actor,
        Target::Org(org_id),
        Attrs::new()
            .code(attr::ENABLED, on_off(on))
            .int(attr::DAYS, days),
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

/// `binding.pinned`: the gateway pinned a secret to the host an agent first relayed it to.
pub fn binding_pinned(
    agent_id: Uuid,
    org_id: Uuid,
    binding_id: Uuid,
    binding_kind: ls_audit::Text,
    secret_id: Uuid,
    host: ls_audit::Text,
) -> Event {
    let attrs = Attrs::new()
        .id(attr::BINDING_ID, binding_id)
        .text(attr::BINDING_KIND, binding_kind)
        .id(attr::SECRET_ID, secret_id)
        .text(attr::HOST, host);
    admin(
        kind::BINDING_PINNED,
        Actor::Agent(agent_id),
        Target::Org(org_id),
        attrs,
    )
}

/// The attributes every workload-identity event starts with: the mapped agent and the issuer
/// host. Each builder adds its own outcome, reason and claims.
fn workload_attrs(agent_id: Option<Uuid>, issuer: &str) -> Attrs {
    let mut attrs = Attrs::new();
    if let Some(agent_id) = agent_id {
        attrs = attrs.id(attr::AGENT_ID, agent_id);
    }
    if let Some(h) = issuer_host(issuer) {
        attrs = attrs.host(attr::ISSUER, h);
    }
    attrs
}

/// `workload_identity.created`: the policy, the agent it maps to (none for an agent platform,
/// whose agents are agents of their own) and the issuer host.
pub fn workload_identity_created(
    actor: Actor,
    policy_id: Uuid,
    agent_id: Option<Uuid>,
    issuer: &str,
) -> Event {
    let attrs = workload_attrs(agent_id, issuer);
    admin(
        kind::WORKLOAD_IDENTITY_CREATED,
        actor,
        Target::WorkloadIdentity(policy_id),
        attrs,
    )
}

/// `workload_identity.deleted`.
pub fn workload_identity_deleted(actor: Actor, policy_id: Uuid, agent_id: Option<Uuid>) -> Event {
    let mut attrs = Attrs::new();
    if let Some(agent_id) = agent_id {
        attrs = attrs.id(attr::AGENT_ID, agent_id);
    }
    admin(
        kind::WORKLOAD_IDENTITY_DELETED,
        actor,
        Target::WorkloadIdentity(policy_id),
        attrs,
    )
}

/// `service_account.*`: a user made, renamed, paused, resumed or deleted an account. Its name never goes to the ledger.
pub fn service_account_changed(kind: Code, actor: Actor, id: Uuid) -> Event {
    admin(kind, actor, Target::ServiceAccount(id), Attrs::new())
}

/// `service_account.trust_added` and `.trust_removed`: the account, the trust and the issuer's host.
pub fn service_account_trust_changed(
    kind: Code,
    actor: Actor,
    id: Uuid,
    trust: Uuid,
    issuer: &str,
) -> Event {
    admin(
        kind,
        actor,
        Target::ServiceAccount(id),
        trust_attrs(trust, issuer),
    )
}

/// `service_account.read_given` and `.read_removed`: the values of one secret, or of a whole environment, which an
/// account may read from now on or no longer.
pub fn service_account_read_changed(kind: Code, actor: Actor, f: &ServiceGrantFacts) -> Event {
    let mut attrs = Attrs::new()
        .id(attr::PROJECT_ID, f.project_id)
        .id(attr::ENVIRONMENT_ID, f.environment_id);
    if let Some(s) = f.secret_id {
        attrs = attrs.id(attr::SECRET_ID, s);
    }
    if f.includes_restricted {
        attrs = attrs.code(attr::MODE, Code::new("includes_restricted"));
    }
    attrs = attrs.int(attr::EXPIRES_AT, f.expires_at.unix_timestamp());
    admin(kind, actor, Target::ServiceAccount(f.account), attrs)
}

/// What [`service_account_read_changed`] records.
pub struct ServiceGrantFacts {
    pub account: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub secret_id: Option<Uuid>,
    pub includes_restricted: bool,
    pub expires_at: time::OffsetDateTime,
}

/// `service_account.signed_in`: a CI job or a server became the account, with the claims its trust names and which run
/// it was, all from the verified identity token.
pub fn service_account_signed_in(
    id: Uuid,
    trust: Uuid,
    issuer: &str,
    claims: &[(String, String)],
) -> Event {
    let mut attrs = trust_attrs(trust, issuer);
    if let Some(t) = claims_text(claims) {
        attrs = attrs.text(attr::CLAIMS, t);
    }
    admin(
        kind::SERVICE_ACCOUNT_SIGNED_IN,
        Actor::ServiceAccount(id),
        Target::ServiceAccount(id),
        attrs,
    )
}

/// `service_account.signed_in` with one of its API keys, to read.
pub fn service_account_key_signed_in(id: Uuid, key: Uuid) -> Event {
    admin(
        kind::SERVICE_ACCOUNT_SIGNED_IN,
        Actor::ServiceAccount(id),
        Target::ServiceAccount(id),
        Attrs::new().id(attr::VIA_KEY_ID, key),
    )
}

/// `service_account.sign_in_refused` for a key that is right and may not be used: from this address, or while the
/// account is paused.
pub fn service_account_key_refused(id: Uuid, key: Uuid, reason: Code) -> Event {
    Event {
        kind: kind::SERVICE_ACCOUNT_SIGN_IN_REFUSED,
        actor: Actor::Service(Code::new("control_plane")),
        target: Some(Target::ServiceAccount(id)),
        outcome: outcome::DENIED,
        attrs: Attrs::new()
            .id(attr::VIA_KEY_ID, key)
            .code(attr::REASON, reason),
    }
}

/// `service_account.access_changed`: what the account may do from now on, as `area=level` pairs.
pub fn service_account_access_changed(
    actor: Actor,
    id: Uuid,
    access: &[(String, String)],
) -> Event {
    let mut attrs = Attrs::new();
    if let Some(access) = claims_text(access) {
        attrs = attrs.text(attr::ACCESS, access);
    }
    admin(
        kind::SERVICE_ACCOUNT_ACCESS_CHANGED,
        actor,
        Target::ServiceAccount(id),
        attrs,
    )
}

/// `secret.read`: a service account was given a secret's value, sealed to its job. `run` is what its token says of the
/// job, from the verified identity token.
pub(crate) fn secret_read(
    account: Uuid,
    through: Through,
    secret: Uuid,
    version: u32,
    run: Option<ls_audit::Text>,
) -> Event {
    let mut attrs = signed_in_with(through).int(attr::VERSION, version.into());
    if let Some(run) = run {
        attrs = attrs.text(attr::CLAIMS, run);
    }
    admin(
        kind::SECRET_READ,
        Actor::ServiceAccount(account),
        Target::Secret(secret),
        attrs,
    )
}

/// `workspace.export_requested`, `workspace.export_approved` and `workspace.export_denied`.
pub fn workspace_export(kind: Code, actor: Actor, org_id: Uuid, export: Uuid) -> Event {
    let attrs = Attrs::new().id(attr::EXPORT_ID, export);
    admin(kind, actor, Target::Org(org_id), attrs)
}

/// `secret.exported`: a secret's value left with an approved export, sealed to the user's command.
pub fn secret_exported(actor: Actor, export: Uuid, secret: Uuid, version: u32) -> Event {
    let attrs = Attrs::new()
        .int(attr::VERSION, version.into())
        .id(attr::EXPORT_ID, export);
    admin(kind::SECRET_EXPORTED, actor, Target::Secret(secret), attrs)
}

/// `service_account.read_refused`: it asked for something it may not read. The names it asked for are not recorded.
pub(crate) fn service_account_read_refused(
    account: Uuid,
    through: Through,
    reason: Code,
    run: Option<ls_audit::Text>,
) -> Event {
    let mut attrs = signed_in_with(through).code(attr::REASON, reason);
    if let Some(run) = run {
        attrs = attrs.text(attr::CLAIMS, run);
    }
    Event {
        kind: kind::SERVICE_ACCOUNT_READ_REFUSED,
        actor: Actor::ServiceAccount(account),
        target: Some(Target::ServiceAccount(account)),
        outcome: outcome::DENIED,
        attrs,
    }
}

/// `service_account.sign_in_refused`: the actor is the control plane, because nobody was authenticated. `claims` is
/// empty unless the token had verified.
pub fn service_account_sign_in_refused(
    id: Uuid,
    trust: Uuid,
    issuer: &str,
    reason: Code,
    claims: &[(String, String)],
) -> Event {
    let mut attrs = trust_attrs(trust, issuer).code(attr::REASON, reason);
    if let Some(t) = claims_text(claims) {
        attrs = attrs.text(attr::CLAIMS, t);
    }
    Event {
        kind: kind::SERVICE_ACCOUNT_SIGN_IN_REFUSED,
        actor: Actor::Service(Code::new("control_plane")),
        target: Some(Target::ServiceAccount(id)),
        outcome: outcome::DENIED,
        attrs,
    }
}

/// What the account that reads signed in with.
fn signed_in_with(through: Through) -> Attrs {
    match through {
        Through::Trust(id) => Attrs::new().id(attr::TRUST_ID, id),
        Through::Key(id) => Attrs::new().id(attr::VIA_KEY_ID, id),
    }
}

fn trust_attrs(trust: Uuid, issuer: &str) -> Attrs {
    let attrs = Attrs::new().id(attr::TRUST_ID, trust);
    match issuer_host(issuer) {
        Some(h) => attrs.host(attr::ISSUER, h),
        None => attrs,
    }
}

/// `name=value` pairs joined by single spaces, for the ledger's bounded text attribute. A pair is
/// kept only when its name is `[A-Za-z0-9_.:-]+` and its value is non-empty printable ASCII
/// without spaces (so the encoding is unambiguous); pairs that do not fit in
/// [`ls_audit::Text::MAX_LEN`] are dropped whole, never cut. `None` when nothing is left.
pub fn claims_text(claims: &[(String, String)]) -> Option<ls_audit::Text> {
    let mut out = String::new();
    for (name, value) in claims {
        let name_ok = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'));
        let value_ok = !value.is_empty() && value.bytes().all(|b| (0x21..=0x7e).contains(&b));
        if !(name_ok && value_ok) {
            continue;
        }
        let pair = format!("{name}={value}");
        let extra = pair.len() + usize::from(!out.is_empty());
        if out.len() + extra > ls_audit::Text::MAX_LEN {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&pair);
    }
    ls_audit::Text::parse(&out).ok()
}

/// `workload_identity.exchanged`: an external token matched the policy and an agent token was
/// minted. Actor is the agent the policy maps to; ids, the issuer host and the verified values
/// of the claims the policy names (`claims`, see [`claims_text`]) are recorded.
pub fn workload_identity_exchanged(
    policy_id: Uuid,
    agent_id: Uuid,
    issuer: &str,
    claims: &[(String, String)],
) -> Event {
    let mut attrs = workload_attrs(Some(agent_id), issuer);
    if let Some(t) = claims_text(claims) {
        attrs = attrs.text(attr::CLAIMS, t);
    }
    Event {
        kind: kind::WORKLOAD_IDENTITY_EXCHANGED,
        actor: Actor::Agent(agent_id),
        target: Some(Target::WorkloadIdentity(policy_id)),
        outcome: outcome::OK,
        attrs,
    }
}

/// `workload_identity.denied`: an exchange for this policy was refused. `reason` is a static
/// code (the verifier's refusal label or `claims`). The agent is not authenticated, so the
/// actor is the control plane. `claims` is empty unless the token had already verified.
pub fn workload_identity_denied(
    policy_id: Uuid,
    agent_id: Option<Uuid>,
    issuer: &str,
    reason: Code,
    claims: &[(String, String)],
) -> Event {
    let mut attrs = workload_attrs(agent_id, issuer).code(attr::REASON, reason);
    if let Some(t) = claims_text(claims) {
        attrs = attrs.text(attr::CLAIMS, t);
    }
    Event {
        kind: kind::WORKLOAD_IDENTITY_DENIED,
        actor: Actor::Service(Code::new("control_plane")),
        target: Some(Target::WorkloadIdentity(policy_id)),
        outcome: outcome::DENIED,
        attrs,
    }
}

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

/// What the ledger says of a limits document: how many rules it has on HTTP calls, never their patterns, and what it
/// says of each other kind of access. `None`: the limits were taken off.
fn limits_attrs(attrs: Attrs, limits: Option<&Limits>) -> Attrs {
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

/// `grant.revoked`.
pub fn grant_revoked(actor: Actor, grant_id: Uuid, agent_id: Uuid) -> Event {
    admin(
        kind::GRANT_REVOKED,
        actor,
        Target::Grant(grant_id),
        Attrs::new().id(attr::AGENT_ID, agent_id),
    )
}

/// `mcp.call`: one remote MCP tool call by `user` in `org_id`. Only the layer, the tool name
/// (a registry name, or `unknown`), the outcome and a static `reason` are recorded: never the
/// call's arguments or result.
pub fn mcp_call(
    user: Uuid,
    org_id: Uuid,
    layer: Code,
    tool: Code,
    outcome: Code,
    reason: Option<Code>,
) -> Event {
    let mut attrs = Attrs::new().code(attr::LAYER, layer).code(attr::TOOL, tool);
    if let Some(r) = reason {
        attrs = attrs.code(attr::REASON, r);
    }
    Event {
        kind: kind::MCP_CALL,
        actor: Actor::User(user),
        target: Some(Target::Org(org_id)),
        outcome,
        attrs,
    }
}

/// `mcp.issuer_revoke`: the issuer-side consent revoke that follows a hub MCP client revoke
/// (task 4.2). `outcome` is `ok` or `error`; a failure carries a static `reason` and nothing
/// the issuer said.
pub fn mcp_issuer_revoke(actor: Actor, org_id: Uuid, outcome: Code, reason: Option<Code>) -> Event {
    let mut attrs = Attrs::new().code(attr::LAYER, Code::new("hub"));
    if let Some(r) = reason {
        attrs = attrs.code(attr::REASON, r);
    }
    Event {
        kind: kind::MCP_ISSUER_REVOKE,
        actor,
        target: Some(Target::Org(org_id)),
        outcome,
        attrs,
    }
}

/// Host name of an OIDC issuer URL, if it is one the ledger accepts. The issuer is the only
/// identity attribute recorded besides the user id: no subject, email, token or claim text.
fn issuer_host(issuer: &str) -> Option<Host> {
    // `http::Uri` keeps the brackets of an IPv6 literal (`[::1]`), which `Host::parse` accepts;
    // splitting the authority on ':' by hand dropped such issuers from the ledger.
    let uri: http::Uri = issuer.parse().ok()?;
    Host::parse(uri.authority()?.host()).ok()
}

fn auth(
    kind: Code,
    user: Uuid,
    target: Option<Target>,
    outcome: Code,
    issuer: &str,
    reason: Option<Code>,
) -> Event {
    let mut attrs = Attrs::new();
    if let Some(h) = issuer_host(issuer) {
        attrs = attrs.host(attr::ISSUER, h);
    }
    if let Some(r) = reason {
        attrs = attrs.code(attr::REASON, r);
    }
    Event {
        kind,
        actor: Actor::User(user),
        target,
        outcome,
        attrs,
    }
}

// The account events below (`auth.*`) go to the user's own account log ([`append_account`], decision WA-2): the
// chain is the user's, so they name no workspace.

/// `auth.sign_in`: a verified human started a session.
pub fn auth_sign_in(user: Uuid, issuer: &str) -> Event {
    auth(kind::AUTH_SIGN_IN, user, None, outcome::OK, issuer, None)
}

/// `auth.sign_out`: the human ended the session (the client discards its tokens).
pub fn auth_sign_out(user: Uuid, issuer: &str) -> Event {
    auth(kind::AUTH_SIGN_OUT, user, None, outcome::OK, issuer, None)
}

/// `auth.email_code.sent|passed|failed`: the second step of a sign-in. Never records the code.
pub fn auth_email_code(kind: Code, user: Uuid, issuer: &str) -> Event {
    let outcome = if kind == kind::AUTH_EMAIL_CODE_FAILED {
        outcome::DENIED
    } else {
        outcome::OK
    };
    auth(kind, user, None, outcome, issuer, None)
}

fn on_off(on: bool) -> Code {
    if on {
        Code::new("on")
    } else {
        Code::new("off")
    }
}

/// `auth.email_code.switched`: the user turned asking for a code at every sign-in on or off.
pub fn auth_email_code_switched(user: Uuid, on: bool) -> Event {
    Event {
        kind: kind::AUTH_EMAIL_CODE_SWITCHED,
        actor: Actor::User(user),
        target: None,
        outcome: outcome::OK,
        attrs: Attrs::new().code(attr::ENABLED, on_off(on)),
    }
}

/// `auth.authenticator.added|removed|passed|failed`, `auth.recovery_code.used`: never the secret or a code.
pub fn auth_authenticator(kind: Code, user: Uuid) -> Event {
    let outcome = if kind == kind::AUTH_AUTHENTICATOR_FAILED {
        outcome::DENIED
    } else {
        outcome::OK
    };
    Event {
        kind,
        actor: Actor::User(user),
        target: None,
        outcome,
        attrs: Attrs::new(),
    }
}

/// `auth.device.added`: a first sign-in from a browser. Never what the browser is, or where.
pub fn auth_device_added(user: Uuid) -> Event {
    Event {
        kind: kind::AUTH_DEVICE_ADDED,
        actor: Actor::User(user),
        target: None,
        outcome: outcome::OK,
        attrs: Attrs::new(),
    }
}

/// `org.restored`: the org's deletion was undone.
pub fn org_restored(by: Actor, org_id: Uuid) -> Event {
    admin(kind::ORG_RESTORED, by, Target::Org(org_id), Attrs::new())
}

/// `org.erased`: the org's data is gone for good. The last event of its ledger.
pub fn org_erased(org_id: Uuid) -> Event {
    admin(
        kind::ORG_ERASED,
        Actor::Service(Code::new("erasure")),
        Target::Org(org_id),
        Attrs::new(),
    )
}

/// `account.suspended` or `account.reinstated`, in the user's own account log.
pub fn account_suspension(by: Actor, suspended: bool) -> Event {
    Event {
        kind: if suspended {
            kind::ACCOUNT_SUSPENDED
        } else {
            kind::ACCOUNT_REINSTATED
        },
        actor: by,
        target: None,
        outcome: outcome::OK,
        attrs: Attrs::new(),
    }
}

/// `account.deletion_requested` or `account.deletion_cancelled`, in the user's own account log.
pub fn account_deletion(by: Actor, requested: bool) -> Event {
    Event {
        kind: if requested {
            kind::ACCOUNT_DELETION_REQUESTED
        } else {
            kind::ACCOUNT_DELETION_CANCELLED
        },
        actor: by,
        target: None,
        outcome: outcome::OK,
        attrs: Attrs::new(),
    }
}

/// `auth.device.signed_out`: the user ended `sessions` console sessions on other devices.
pub fn auth_device_signed_out(user: Uuid, sessions: usize) -> Event {
    Event {
        kind: kind::AUTH_DEVICE_SIGNED_OUT,
        actor: Actor::User(user),
        target: None,
        outcome: outcome::OK,
        attrs: Attrs::new().int(attr::COUNT, i64::try_from(sessions).unwrap_or(i64::MAX)),
    }
}

/// `auth.sign_in_pass.given`: an owner or admin let `member` into the org without a code for 24 hours.
pub fn sign_in_pass_given(user: Uuid, org_id: Uuid, member: Uuid) -> Event {
    let attrs = Attrs::new().id(attr::MEMBER_ID, member);
    membership(kind::AUTH_SIGN_IN_PASS_GIVEN, user, org_id, attrs)
}

/// `auth.password_reset.link_made`: an owner or admin made a password reset link for `member`.
pub fn password_reset_link_made(user: Uuid, org_id: Uuid, member: Uuid) -> Event {
    let attrs = Attrs::new().id(attr::MEMBER_ID, member);
    membership(kind::AUTH_PASSWORD_RESET_LINK_MADE, user, org_id, attrs)
}

/// `auth.password_reset.link_made` by `locksmith password-reset-link` on the server, for `member`.
pub fn password_reset_link_made_on_server(org_id: Uuid, member: Uuid) -> Event {
    admin(
        kind::AUTH_PASSWORD_RESET_LINK_MADE,
        Actor::Service(ls_audit::service::SERVER_COMMAND),
        Target::Org(org_id),
        Attrs::new().id(attr::MEMBER_ID, member),
    )
}

/// `auth.password_reset.emailed`: a reset link went to the user's own address.
pub fn password_reset_emailed(user: Uuid, org_id: Uuid) -> Event {
    membership(
        kind::AUTH_PASSWORD_RESET_EMAILED,
        user,
        org_id,
        Attrs::new(),
    )
}

/// `auth.password_reset.done`: the user chose a new password with a reset link.
pub fn password_reset_done(user: Uuid, org_id: Uuid) -> Event {
    membership(kind::AUTH_PASSWORD_RESET_DONE, user, org_id, Attrs::new())
}

/// What a diagnostics export held, for its `diagnostics.logs_exported` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogExport {
    /// `ndjson`, `otlp_json` or `csv`.
    pub format: Code,
    /// The time range, Unix seconds.
    pub from: i64,
    pub to: i64,
    pub records: i64,
    pub bytes: i64,
    /// Values the export's second redaction scan changed.
    pub redacted: i64,
}

/// `diagnostics.logs_exported`: `actor` exported operational logs (never a log line, only the size and range).
pub fn diagnostics_logs_exported(actor: Actor, org_id: Uuid, export: LogExport) -> Event {
    admin(
        kind::DIAGNOSTICS_LOGS_EXPORTED,
        actor,
        Target::Org(org_id),
        Attrs::new()
            .code(attr::FORMAT, export.format)
            .int(attr::FROM_TIME, export.from)
            .int(attr::TO_TIME, export.to)
            .int(attr::RECORDS, export.records)
            .int(attr::BYTES, export.bytes)
            .int(attr::REDACTED, export.redacted),
    )
}

/// `diagnostics.logs_viewed`: `actor` read operational logs (never a log line, only how many came back).
pub fn diagnostics_logs_viewed(actor: Actor, org_id: Uuid, records: i64) -> Event {
    admin(
        kind::DIAGNOSTICS_LOGS_VIEWED,
        actor,
        Target::Org(org_id),
        Attrs::new().int(attr::RECORDS, records),
    )
}

/// `org.sign_in_rules_reset`: `locksmith sign-in-rules reset` turned every method back on and stopped requiring a
/// code.
pub fn org_sign_in_rules_reset(org_id: Uuid) -> Event {
    admin(
        kind::ORG_SIGN_IN_RULES_RESET,
        Actor::Service(ls_audit::service::SERVER_COMMAND),
        Target::Org(org_id),
        Attrs::new(),
    )
}

/// `auth.email_code.switched` (off) by `locksmith sign-in-rules reset`, in the user's account log.
pub fn email_code_switched_by_server(user: Uuid) -> Event {
    Event {
        kind: kind::AUTH_EMAIL_CODE_SWITCHED,
        actor: Actor::Service(ls_audit::service::SERVER_COMMAND),
        target: None,
        outcome: outcome::OK,
        attrs: Attrs::new()
            .id(attr::MEMBER_ID, user)
            .code(attr::ENABLED, on_off(false)),
    }
}

/// `auth.authenticator.removed` by `locksmith sign-in-rules reset`, in the user's account log.
pub fn authenticator_removed_by_server(user: Uuid) -> Event {
    Event {
        kind: kind::AUTH_AUTHENTICATOR_REMOVED,
        actor: Actor::Service(ls_audit::service::SERVER_COMMAND),
        target: None,
        outcome: outcome::OK,
        attrs: Attrs::new().id(attr::MEMBER_ID, user),
    }
}

/// What a change of the sign-in rules did, as `org.sign_in_rules_changed` says it: the loosest part of it, because the
/// owners are told of one.
pub const RULE_CHANGES: [&str; 4] = ["code_off", "method_on", "code_on", "method_off"];

fn rule_change(before: &crate::users::SignInRules, after: &crate::users::SignInRules) -> Code {
    let on = |was: bool, is: bool| is && !was;
    if on(after.require_email_code, before.require_email_code) {
        Code::new("code_off")
    } else if on(before.allow_password, after.allow_password)
        || on(before.allow_google, after.allow_google)
        || on(before.allow_github, after.allow_github)
    {
        Code::new("method_on")
    } else if on(before.require_email_code, after.require_email_code) {
        Code::new("code_on")
    } else {
        Code::new("method_off")
    }
}

/// `org.sign_in_rules_changed`: the methods the org now accepts, whether it requires a code, and what changed.
pub fn org_sign_in_rules_changed(
    user: Uuid,
    org_id: Uuid,
    before: &crate::users::SignInRules,
    rules: &crate::users::SignInRules,
) -> Event {
    let allow = match (rules.allow_github, rules.allow_google, rules.allow_password) {
        (true, true, true) => Code::new("github.google.password"),
        (true, true, false) => Code::new("github.google"),
        (true, false, true) => Code::new("github.password"),
        (false, true, true) => Code::new("google.password"),
        (true, false, false) => Code::new("github"),
        (false, true, false) => Code::new("google"),
        (false, false, true) => Code::new("password"),
        (false, false, false) => Code::new("none"),
    };
    admin(
        kind::ORG_SIGN_IN_RULES_CHANGED,
        Actor::User(user),
        Target::Org(org_id),
        Attrs::new()
            .code(attr::ALLOW, allow)
            .code(attr::ENABLED, on_off(rules.require_email_code))
            .code(attr::CHANGE, rule_change(before, rules)),
    )
}

/// `auth.verify_failed`: a known user's identity was refused; `reason` is a static code.
pub fn auth_verify_failed(user: Uuid, issuer: &str, reason: Code) -> Event {
    auth(
        kind::AUTH_VERIFY_FAILED,
        user,
        None,
        outcome::DENIED,
        issuer,
        Some(reason),
    )
}

/// `auth.identity_linked`: a new identity was added to the user by its verified email.
pub fn auth_identity_linked(user: Uuid, issuer: &str, method: crate::auth::SignInMethod) -> Event {
    use crate::auth::SignInMethod;
    let mut event = auth(
        kind::AUTH_IDENTITY_LINKED,
        user,
        None,
        outcome::OK,
        issuer,
        None,
    );
    let method = match method {
        SignInMethod::Password => Code::new("password"),
        SignInMethod::Google => Code::new("google"),
        SignInMethod::Github => Code::new("github"),
        SignInMethod::Other => Code::new("other"),
    };
    event.attrs = event.attrs.code(attr::METHOD, method);
    event
}

/// `notification.rules_changed`: an owner changed the org's notification rules or turned email
/// alerts on or off (N1). Which rules is in the table, not the ledger.
pub fn notification_rules_changed(actor: Actor, org_id: Uuid) -> Event {
    admin(
        kind::NOTIFICATION_RULES_CHANGED,
        actor,
        Target::Org(org_id),
        Attrs::new(),
    )
}

/// `notification.delivery_failed`: an email could not be delivered after its retries (N1
/// decision 7). `reason` is a fixed slug, never provider text.
pub fn notification_delivery_failed(org_id: Uuid, reason: Code) -> Event {
    Event {
        kind: kind::NOTIFICATION_DELIVERY_FAILED,
        actor: Actor::Service(Code::new("control_plane")),
        target: Some(Target::Org(org_id)),
        outcome: outcome::ERROR,
        attrs: Attrs::new()
            .code(attr::CHANNEL, Code::new("email"))
            .code(attr::REASON, reason),
    }
}

/// `policy.changed`: an owner turned a built-in policy on or off (GP-1 to GP-7).
pub fn policy_changed(actor: Actor, org_id: Uuid, policy: Code, enabled: bool) -> Event {
    let state = if enabled {
        Code::new("on")
    } else {
        Code::new("off")
    };
    admin(
        kind::POLICY_CHANGED,
        actor,
        Target::Org(org_id),
        Attrs::new()
            .code(attr::POLICY, policy)
            .code(attr::ENABLED, state),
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

/// What a Kubernetes cluster's event records: ids only.
#[derive(Debug, Clone, Copy)]
pub struct ClusterFacts {
    pub org_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub cluster_id: Uuid,
}

fn cluster_attrs(f: &ClusterFacts) -> Attrs {
    Attrs::new()
        .id(attr::PROJECT_ID, f.project_id)
        .id(attr::ENVIRONMENT_ID, f.environment_id)
        .id(attr::CLUSTER_ID, f.cluster_id)
}

/// `kubernetes.cluster_added` or `kubernetes.cluster_removed` (`kind`).
pub fn cluster_event(kind: Code, actor: Actor, f: &ClusterFacts) -> Event {
    admin(kind, actor, Target::Org(f.org_id), cluster_attrs(f))
}

/// `kubernetes.delivered`: a cluster got a secret version for the first time. The actor is the API: the operator
/// signs in as no user.
pub fn cluster_delivered(f: &ClusterFacts, secret_id: Uuid, version: i32) -> Event {
    admin(
        kind::KUBERNETES_DELIVERED,
        Actor::Service(Code::new("control_plane")),
        Target::Secret(secret_id),
        cluster_attrs(f)
            .id(attr::SECRET_ID, secret_id)
            .int(attr::VERSION, i64::from(version)),
    )
}

/// `scan.source_added` or `scan.source_removed` (`kind`): the id, never the repository's name.
pub fn scan_source_event(kind: Code, actor: Actor, org_id: Uuid, source_id: Uuid) -> Event {
    admin(
        kind,
        actor,
        Target::Org(org_id),
        Attrs::new().id(attr::SCAN_SOURCE_ID, source_id),
    )
}

/// `scan.finding_decided`: what a user made of a finding. Never where it is.
pub fn scan_finding_decided(
    actor: Actor,
    org_id: Uuid,
    source_id: Uuid,
    finding_id: Uuid,
    state: Code,
    reason: Option<Code>,
) -> Event {
    let mut attrs = Attrs::new()
        .id(attr::SCAN_SOURCE_ID, source_id)
        .id(attr::FINDING_ID, finding_id)
        .code(attr::STATE, state);
    if let Some(reason) = reason {
        attrs = attrs.code(attr::REASON, reason);
    }
    admin(
        kind::SCAN_FINDING_DECIDED,
        actor,
        Target::Org(org_id),
        attrs,
    )
}

/// The `rule` of a [`leaked_keys`] alert.
pub const LEAKED_KEY: Code = Code::new("leaked_key");

/// `security.alert` of the rule `leaked_key`: a scan found `count` keys this repository did not have before.
pub fn leaked_keys(org_id: Uuid, source_id: Uuid, count: i64) -> Event {
    Event {
        kind: kind::SECURITY_ALERT,
        actor: Actor::Service(ls_audit::service::SECURITY),
        target: Some(Target::Org(org_id)),
        outcome: outcome::OK,
        attrs: Attrs::new()
            .code(attr::RULE, LEAKED_KEY)
            .id(attr::SCAN_SOURCE_ID, source_id)
            .int(attr::COUNT, count),
    }
}

/// A finding that is the current value of a stored secret: ids only.
#[derive(Debug, Clone, Copy)]
pub struct StoredSecretFacts {
    pub source_id: Uuid,
    pub finding_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub secret_id: Uuid,
    pub version: i32,
}

/// `scan.stored_secret_found`: a scan found the value a stored secret has now.
pub fn scan_stored_secret_found(f: &StoredSecretFacts) -> Event {
    admin(
        kind::SCAN_STORED_SECRET_FOUND,
        Actor::Service(ls_audit::service::SECURITY),
        Target::Secret(f.secret_id),
        Attrs::new()
            .id(attr::SCAN_SOURCE_ID, f.source_id)
            .id(attr::FINDING_ID, f.finding_id)
            .id(attr::PROJECT_ID, f.project_id)
            .id(attr::ENVIRONMENT_ID, f.environment_id)
            .id(attr::SECRET_ID, f.secret_id)
            .int(attr::VERSION, i64::from(f.version)),
    )
}

/// `scan.settings_changed`.
pub fn scan_settings_changed(actor: Actor, org_id: Uuid) -> Event {
    admin(
        kind::SCAN_SETTINGS_CHANGED,
        actor,
        Target::Org(org_id),
        Attrs::new(),
    )
}

/// What an integration event records: ids and the provider, never a name, a key or a value.
#[derive(Debug, Clone)]
pub struct IntegrationFacts {
    pub org_id: Uuid,
    /// `None`: the connection belongs to the workspace, not to a project.
    pub project_id: Option<Uuid>,
    pub connection_id: Uuid,
    /// The built-in provider id (checked against the list before it gets here).
    pub provider: String,
    /// `(environment, sync)` for a sync event.
    pub sync: Option<(Uuid, Uuid)>,
}

fn integration_attrs(f: &IntegrationFacts) -> Attrs {
    let mut attrs = Attrs::new();
    if let Some(project) = f.project_id {
        attrs = attrs.id(attr::PROJECT_ID, project);
    }
    attrs = attrs.id(attr::CONNECTION_ID, f.connection_id);
    if let Ok(t) = Text::parse(&f.provider) {
        attrs = attrs.text(attr::PROVIDER, t);
    }
    if let Some((environment, sync)) = f.sync {
        attrs = attrs
            .id(attr::ENVIRONMENT_ID, environment)
            .id(attr::SYNC_ID, sync);
    }
    attrs
}

/// `integration.connection_*` or `integration.sync_*` (`kind`) for an add, change or removal.
/// `integration.github_app_setup_started`: the person and the org, nothing else.
pub fn github_app_setup_started(actor: Actor, org_id: Uuid) -> Event {
    admin(
        ls_audit::kind::GITHUB_APP_SETUP,
        actor,
        Target::Org(org_id),
        Attrs::new(),
    )
}

pub fn integration_event(kind: Code, actor: Actor, f: &IntegrationFacts) -> Event {
    admin(kind, actor, Target::Org(f.org_id), integration_attrs(f))
}

/// `secret.synced`: a sync wrote `secret`'s `version` to the other system (`change`: created or updated there), at
/// `host` when the provider's address is known.
pub fn secret_synced(
    actor: Actor,
    f: &IntegrationFacts,
    secret: Uuid,
    version: u32,
    change: Code,
    host: Option<&Host>,
) -> Event {
    let mut attrs = integration_attrs(f)
        .int(attr::VERSION, i64::from(version))
        .code(attr::CHANGE, change);
    if let Some(h) = host {
        attrs = attrs.host(attr::HOST, h.clone());
    }
    Event {
        kind: kind::SECRET_SYNCED,
        actor,
        target: Some(Target::Secret(secret)),
        outcome: outcome::OK,
        attrs,
    }
}

/// What one sync run did, in counts.
#[derive(Debug, Clone, Copy, Default)]
pub struct RunCounts {
    pub created: i64,
    pub updated: i64,
    pub deleted: i64,
    pub failed: i64,
}

/// `integration.sync_ran`: outcome `ok`, or `error` with a static `reason`.
pub fn integration_sync_ran(
    actor: Actor,
    f: &IntegrationFacts,
    counts: RunCounts,
    failure: Option<Code>,
    host: Option<&Host>,
) -> Event {
    let mut attrs = integration_attrs(f)
        .int(attr::CREATED, counts.created)
        .int(attr::UPDATED, counts.updated)
        .int(attr::DELETED, counts.deleted)
        .int(attr::FAILED, counts.failed);
    if let Some(r) = failure {
        attrs = attrs.code(attr::REASON, r);
    }
    if let Some(h) = host {
        attrs = attrs.host(attr::HOST, h.clone());
    }
    Event {
        kind: kind::INTEGRATION_SYNC_RAN,
        actor,
        target: Some(Target::Org(f.org_id)),
        outcome: if failure.is_some() {
            outcome::ERROR
        } else {
            outcome::OK
        },
        attrs,
    }
}

/// `integration.sync_imported`: outcome `ok`, or `error` with a static `reason`.
pub fn integration_sync_imported(
    actor: Actor,
    f: &IntegrationFacts,
    counts: RunCounts,
    failure: Option<Code>,
) -> Event {
    let mut attrs = integration_attrs(f)
        .int(attr::CREATED, counts.created)
        .int(attr::UPDATED, counts.updated)
        .int(attr::FAILED, counts.failed);
    if let Some(r) = failure {
        attrs = attrs.code(attr::REASON, r);
    }
    Event {
        kind: kind::INTEGRATION_SYNC_IMPORTED,
        actor,
        target: Some(Target::Org(f.org_id)),
        outcome: if failure.is_some() {
            outcome::ERROR
        } else {
            outcome::OK
        },
        attrs,
    }
}

/// `integration.sync_failing`: a sync failed and no automatic try is left (outcome `error`, a static `reason`). Its
/// owners and admins are told; written once until a run works again.
pub fn integration_sync_failing(actor: Actor, f: &IntegrationFacts, reason: Code) -> Event {
    Event {
        kind: kind::INTEGRATION_SYNC_FAILING,
        actor,
        target: Some(Target::Org(f.org_id)),
        outcome: outcome::ERROR,
        attrs: integration_attrs(f).code(attr::REASON, reason),
    }
}

/// What a certificate authority event records: ids and the key's algorithm, never a name or a key.
#[derive(Debug, Clone, Copy)]
pub struct AuthorityFacts {
    pub org_id: Uuid,
    pub ca_id: Uuid,
    pub parent_id: Option<Uuid>,
    pub algorithm: ls_pki::Algorithm,
}

fn authority(kind: Code, actor: Actor, f: &AuthorityFacts) -> Event {
    let mut attrs = Attrs::new().id(attr::CA_ID, f.ca_id);
    if let Ok(alg) = ls_audit::Text::parse(f.algorithm.key()) {
        attrs = attrs.text(attr::ALGORITHM, alg);
    }
    if let Some(parent) = f.parent_id {
        attrs = attrs.id(attr::PARENT_ID, parent);
    }
    admin(kind, actor, Target::Org(f.org_id), attrs)
}

/// `certificate_authority.created`: a root, an intermediate (`parent_id`) or an authority an outside root certifies.
pub fn authority_created(actor: Actor, f: &AuthorityFacts) -> Event {
    authority(kind::CERTIFICATE_AUTHORITY_CREATED, actor, f)
}

/// `certificate_authority.activated`: an authority an outside root certifies took its certificate.
pub fn authority_activated(actor: Actor, f: &AuthorityFacts) -> Event {
    authority(kind::CERTIFICATE_AUTHORITY_ACTIVATED, actor, f)
}

/// `certificate_authority.disabled`: it issues nothing more. An intermediate also goes on its parent's
/// revocation list, with its `reason`.
pub fn authority_disabled(
    actor: Actor,
    f: &AuthorityFacts,
    reason: Option<ls_pki::crl::Reason>,
) -> Event {
    let mut e = authority(kind::CERTIFICATE_AUTHORITY_DISABLED, actor, f);
    if let Some(r) = reason
        && let Ok(r) = ls_audit::Text::parse(r.key())
    {
        e.attrs = e.attrs.text(attr::REASON, r);
    }
    e
}

fn certificate(
    kind: Code,
    actor: Actor,
    org_id: Uuid,
    ca_id: Uuid,
    id: Uuid,
    serial: &str,
    attrs: Attrs,
) -> Event {
    let mut attrs = attrs.id(attr::CA_ID, ca_id).id(attr::CERTIFICATE_ID, id);
    if let Ok(s) = ls_audit::Text::parse(serial) {
        attrs = attrs.text(attr::SERIAL, s);
    }
    admin(kind, actor, Target::Org(org_id), attrs)
}

/// `certificate.issued`: the serial and the algorithm of the certificate's key. Never its names.
pub fn certificate_issued(
    actor: Actor,
    org_id: Uuid,
    ca_id: Uuid,
    id: Uuid,
    serial: &str,
    key_type: &str,
) -> Event {
    let mut attrs = Attrs::new();
    if let Ok(k) = ls_audit::Text::parse(key_type) {
        attrs = attrs.text(attr::ALGORITHM, k);
    }
    certificate(
        kind::CERTIFICATE_ISSUED,
        actor,
        org_id,
        ca_id,
        id,
        serial,
        attrs,
    )
}

/// `certificate.revoked`, with the reason (`key_compromise`, ...).
pub fn certificate_revoked(
    actor: Actor,
    org_id: Uuid,
    ca_id: Uuid,
    id: Uuid,
    serial: &str,
    reason: ls_pki::crl::Reason,
) -> Event {
    let mut attrs = Attrs::new();
    if let Ok(r) = ls_audit::Text::parse(reason.key()) {
        attrs = attrs.text(attr::REASON, r);
    }
    certificate(
        kind::CERTIFICATE_REVOKED,
        actor,
        org_id,
        ca_id,
        id,
        serial,
        attrs,
    )
}

#[cfg(test)]
mod tests {
    use super::issuer_host;

    #[test]
    fn issuer_host_parses_names_ports_and_ipv6() {
        let host = |s: &str| issuer_host(s).map(|h| h.as_str().to_owned());
        assert_eq!(
            host("https://Issuer.Example.com/realms/x"),
            Some("issuer.example.com".into())
        );
        assert_eq!(
            host("https://token.actions.githubusercontent.com"),
            Some("token.actions.githubusercontent.com".into())
        );
        assert_eq!(
            host("http://localhost:8080/realms/ls"),
            Some("localhost".into())
        );
        assert_eq!(
            host("https://user@idp.example:8443/x?y#z"),
            Some("idp.example".into())
        );
        assert_eq!(host("https://[::1]:8443/realms/ls"), Some("[::1]".into()));
        assert_eq!(host("not a url"), None);
        assert_eq!(host(""), None);
    }
}
