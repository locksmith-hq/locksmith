//! Gateway bindings.

use super::*;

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
