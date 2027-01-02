//! Certificate authorities and certificates.

use super::*;

/// What a certificate authority event records: ids and the key's algorithm, never a name or a key.
#[derive(Debug, Clone, Copy)]
pub struct AuthorityFacts {
    pub org_id: Uuid,
    pub ca_id: Uuid,
    pub parent_id: Option<Uuid>,
    pub algorithm: ls_pki::Algorithm,
}

pub(super) fn authority(kind: Code, actor: Actor, f: &AuthorityFacts) -> Event {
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
