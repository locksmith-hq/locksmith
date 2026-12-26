//! Making a workspace for somebody else, for a build where a user may do that (a company's workspaces, paid). Nothing here
//! says who may: the caller has checked it.
//!
//! The three steps run in one transaction bound to the new workspace ([`crate::db::bind_org`]): [`create`], then what the
//! build adds of its own, such as the plan the owner's seat counts on, then [`invite_owner`]. The invite is mailed after
//! the commit ([`OwnerInvite::send`]).

use std::sync::Arc;

use uuid::Uuid;

use crate::api::{InviteCreated, members};
use crate::app::AppState;
use crate::audit;
use crate::auth::OrgRole;
use crate::db::sql::{self, PgConnection};
use crate::problem::ApiError;
use crate::project_access::InviteAccess;
use crate::sign_in_policy::SignInPolicy;

/// `400` unless `name` can be a workspace's name.
pub fn check_name(name: &str) -> Result<(), ApiError> {
    crate::api::validate_name(name)
}

/// `address` as an invite keeps it, or `400`.
pub fn clean_email(address: &str) -> Result<String, ApiError> {
    members::clean_email(address)
}

/// Makes the workspace `id`, which the transaction is bound to, and answers its public id. `by` is on its audit log, but
/// is no member of it, and it does not count as one they created (`LOCKSMITH_MAX_OWNED_WORKSPACES`).
pub async fn create(
    c: &mut PgConnection,
    id: Uuid,
    name: &str,
    by: Uuid,
) -> Result<String, ApiError> {
    let public_id: String =
        sql::query_scalar("INSERT INTO orgs (id, name) VALUES ($1, $2) RETURNING public_id")
            .bind(id)
            .bind(name)
            .fetch_one(&mut *c)
            .await?;
    audit::append(c, id, &audit::org_created(by, id)).await?;
    Ok(public_id)
}

/// An owner's invite, written and not yet mailed. No `Debug`: it carries the link's token.
pub struct OwnerInvite(members::OpenedInvite);

/// Invites `email` ([`clean_email`]) to the bound workspace as an owner. Refused as any invite is: `409` when the address
/// is a member, is invited or may not be, `403 plan-limit` when there is no seat.
pub async fn invite_owner(
    c: &mut PgConnection,
    policy: &Arc<dyn SignInPolicy>,
    org_id: Uuid,
    by: Uuid,
    email: &str,
) -> Result<OwnerInvite, ApiError> {
    members::open_invite(
        c,
        policy,
        org_id,
        by,
        email,
        OrgRole::Owner,
        &InviteAccess::default(),
    )
    .await
    .map(OwnerInvite)
}

impl OwnerInvite {
    /// Mails the link where the server sends email. The answer is the only place the token is given.
    pub async fn send(self, state: &AppState) -> InviteCreated {
        self.0.send(state).await
    }
}
