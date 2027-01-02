//! Secrets, their versions and changes that wait for approval.

use super::*;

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
