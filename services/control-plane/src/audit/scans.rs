//! Secret scans and leaked keys.

use super::*;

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
