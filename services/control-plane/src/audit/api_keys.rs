//! API keys.

use super::*;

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
