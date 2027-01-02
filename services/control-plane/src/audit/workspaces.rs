//! The workspace, its projects and environments.

use super::*;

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
