//! Connections, syncs and clusters.

use super::*;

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
