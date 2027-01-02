//! Members and invites.

use super::*;

/// A member or invite event: the person acting, the org, and ids and the role in `attrs`. Never
/// an email address.
pub(super) fn membership(kind: Code, user: Uuid, org_id: Uuid, attrs: Attrs) -> Event {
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
