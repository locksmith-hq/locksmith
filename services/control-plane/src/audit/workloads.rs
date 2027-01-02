//! Workload identities and service accounts.

use super::*;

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
pub(super) fn signed_in_with(through: Through) -> Attrs {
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
