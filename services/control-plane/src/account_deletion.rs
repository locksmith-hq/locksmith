//! Deleting an account and a workspace, and undoing it (owner, 2026-12-25, AD-1 to AD-8; migration 0190).
//!
//! Deleting an account ends its access at once and erases it [`UNDO_DAYS`] days later ([`crate::erasure`]); until then
//! signing in and undoing it brings it back.
//! - A workspace with other members is left, as `DELETE /v1/orgs/current/members/{me}` leaves it, and stays with them.
//!   A membership does not come back with an undo.
//! - A workspace with no other member is deleted with the account, and comes back with it.
//! - The last owner of a workspace with other members is refused: they make someone else an owner first, or delete the
//!   workspace. Nobody is made an owner for them.
//!
//! No plan, unpaid bill or hold stops it.

use time::OffsetDateTime;
use uuid::Uuid;

use crate::audit;
use crate::db::bind_org;
use crate::db::sql::{self, PgConnection};
use crate::problem::ApiError;

/// Days a deleted account or workspace can be brought back. The erase functions of migration 0190 have the same number
/// as the fewest they accept.
pub const UNDO_DAYS: i32 = 30;

/// What becomes of one of the user's workspaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// It has other members and another owner: the user leaves it.
    Left,
    /// The user is its only member: it is deleted too.
    Deleted,
    /// The user is the last owner and it has other members: the account cannot be deleted yet.
    NeedsOwner,
    /// This install's own workspace, which cannot be deleted, and the user is its last owner.
    Install,
    /// The user is its only member, and this build does not let it be deleted now ([`Workspace::reason`]).
    Kept,
}

impl Fate {
    pub fn blocks(self) -> bool {
        matches!(self, Self::NeedsOwner | Self::Install | Self::Kept)
    }
}

/// One of the user's workspaces, as deleting the account finds it.
#[derive(Debug, Clone)]
pub struct Workspace {
    pub id: Uuid,
    pub public_id: String,
    pub name: String,
    pub fate: Fate,
    /// Why it cannot be deleted now, with [`Fate::Kept`].
    pub reason: Option<String>,
    /// Members other than the user.
    pub others: i64,
    pub secrets: i64,
}

/// The user's workspaces that are not deleted, and what deleting the account does to each. Leaves the transaction bound
/// to the last one. With `lock`, nobody joins one or changes its owners until the transaction ends.
pub async fn workspaces(
    c: &mut PgConnection,
    user: Uuid,
    install: Option<Uuid>,
    lock: bool,
) -> Result<Vec<Workspace>, ApiError> {
    let mine: Vec<(Uuid, String, String)> = as_member(
        c,
        user,
        "SELECT o.id, o.public_id, o.name FROM memberships m JOIN orgs o ON o.id = m.org_id \
         WHERE m.user_id = $1 AND o.deleted_at IS NULL ORDER BY o.id",
    )
    .await?;
    let mut out = Vec::with_capacity(mine.len());
    for (id, public_id, name) in mine {
        bind_org(c, id).await?;
        if lock {
            // A new membership takes a lock on its workspace's row, so it waits for this one.
            for statement in [
                "SELECT 1 FROM orgs WHERE id = $1 FOR UPDATE",
                "SELECT 1 FROM memberships WHERE org_id = $1 ORDER BY user_id FOR UPDATE",
            ] {
                sql::query(statement).bind(id).fetch_all(&mut *c).await?;
            }
        }
        let (others, other_owners, owner, secrets): (i64, i64, bool, i64) = sql::query_as(
            "SELECT count(*) FILTER (WHERE user_id <> $2), \
                    count(*) FILTER (WHERE user_id <> $2 AND role = 'owner'), \
                    coalesce(bool_or(user_id = $2 AND role = 'owner'), false), \
                    (SELECT count(*) FROM secrets WHERE org_id = $1) \
               FROM memberships WHERE org_id = $1",
        )
        .bind(id)
        .bind(user)
        .fetch_one(&mut *c)
        .await?;
        let last_owner = owner && other_owners == 0;
        let mut reason = None;
        let fate = match (others, last_owner) {
            (_, true) if install == Some(id) => Fate::Install,
            (0, _) if install != Some(id) => {
                reason = deletion_blocked(c).await?;
                if reason.is_some() {
                    Fate::Kept
                } else {
                    Fate::Deleted
                }
            }
            (_, true) => Fate::NeedsOwner,
            _ => Fate::Left,
        };
        out.push(Workspace {
            id,
            public_id,
            name,
            fate,
            reason,
            others,
            secrets,
        });
    }
    Ok(out)
}

/// Rows of a query on the user's own memberships (`$1` is the user), in whatever workspace. `app.login_user` shows
/// them, and is cleared again.
async fn as_member<T>(
    c: &mut PgConnection,
    user: Uuid,
    query: &'static str,
) -> Result<Vec<T>, ApiError>
where
    T: for<'r> sql::FromRow<'r, sql::PgRow> + Send + Unpin,
{
    let set = "SELECT set_config('app.login_user', $1, true)";
    sql::query(set)
        .bind(user.to_string())
        .execute(&mut *c)
        .await?;
    let rows = sql::query_as(query).bind(user).fetch_all(&mut *c).await?;
    sql::query(set).bind("").execute(&mut *c).await?;
    Ok(rows)
}

/// When the account is erased, if the user asked for that. Locks the user's row.
pub async fn erase_after(
    c: &mut PgConnection,
    user: Uuid,
) -> Result<Option<OffsetDateTime>, ApiError> {
    Ok(
        sql::query_scalar("SELECT erase_after FROM users WHERE id = $1 FOR UPDATE")
            .bind(user)
            .fetch_optional(&mut *c)
            .await?
            .flatten(),
    )
}

/// Deletes the account of `user`, whose rows the transaction has open ([`crate::db::Database::with_account`]), and says
/// when it is erased. `409` naming the workspaces that stop it, with nothing changed.
pub async fn schedule(
    c: &mut PgConnection,
    user: Uuid,
    install: Option<Uuid>,
) -> Result<OffsetDateTime, ApiError> {
    if erase_after(c, user).await?.is_some() {
        return Err(ApiError::account_deletion_pending());
    }
    let workspaces = workspaces(c, user, install, true).await?;
    if workspaces.iter().any(|w| w.fate == Fate::Install) {
        return Err(ApiError::conflict(
            "You are the last owner of this Locksmith. Make someone else an owner first.",
        ));
    }
    let ownerless: Vec<&str> = workspaces
        .iter()
        .filter(|w| w.fate == Fate::NeedsOwner)
        .map(|w| w.name.as_str())
        .collect();
    let mut stops = Vec::new();
    if !ownerless.is_empty() {
        stops.push(format!(
            "You are the last owner of {}. Make someone else an owner there, or delete the workspace, first.",
            ownerless.join(", ")
        ));
    }
    stops.extend(
        workspaces
            .iter()
            .filter_map(|w| Some(format!("{}: {}", w.name, w.reason.as_deref()?))),
    );
    if !stops.is_empty() {
        return Err(ApiError::conflict(stops.join(" ")));
    }
    let principals: Vec<String> = sql::query_scalar(
        "SELECT issuer || '|' || subject FROM user_identities WHERE user_id = $1",
    )
    .bind(user)
    .fetch_all(&mut *c)
    .await?;
    for w in &workspaces {
        bind_org(c, w.id).await?;
        if w.fate == Fate::Deleted {
            delete_workspace(c, w.id, user, Some(user)).await?;
        } else {
            leave(c, w.id, user, &principals).await?;
        }
    }
    let at: OffsetDateTime = sql::query_scalar(
        "UPDATE users SET deletion_requested_at = now(), erase_after = now() + make_interval(days => $2), \
                          erase_reminded_at = NULL \
          WHERE id = $1 RETURNING erase_after",
    )
    .bind(user)
    .bind(UNDO_DAYS)
    .fetch_one(&mut *c)
    .await?;
    crate::devices::revoke(c, user, None, None).await?;
    sql::query(
        "UPDATE proven_sign_ins SET expires_at = now() WHERE user_id = $1 AND expires_at > now()",
    )
    .bind(user)
    .execute(&mut *c)
    .await?;
    audit::append_account(c, user, &audit::account_deletion(user, true)).await?;
    Ok(at)
}

/// Keeps the account after all, and brings back the workspaces that went with it. `409` when it is not being deleted,
/// or the time to undo it has passed.
pub async fn undo(c: &mut PgConnection, user: Uuid) -> Result<(), ApiError> {
    let at = erase_after(c, user)
        .await?
        .ok_or_else(|| ApiError::conflict("This account is not being deleted."))?;
    if at <= OffsetDateTime::now_utc() {
        return Err(ApiError::conflict(
            "This account can no longer be brought back.",
        ));
    }
    let with_it: Vec<(Uuid,)> = as_member(
        c,
        user,
        "SELECT o.id FROM memberships m JOIN orgs o ON o.id = m.org_id \
         WHERE m.user_id = $1 AND o.deleted_with_user = $1 AND o.erased_at IS NULL ORDER BY o.id",
    )
    .await?;
    for (id,) in with_it {
        bind_org(c, id).await?;
        restore_workspace(c, id, user).await?;
    }
    sql::query(
        "UPDATE users SET deletion_requested_at = NULL, erase_after = NULL, erase_reminded_at = NULL WHERE id = $1",
    )
    .bind(user)
    .execute(&mut *c)
    .await?;
    audit::append_account(c, user, &audit::account_deletion(user, false)).await?;
    Ok(())
}

/// The user's membership of the bound workspace ends for good, with everything there that acted for them.
async fn leave(
    c: &mut PgConnection,
    org_id: Uuid,
    user: Uuid,
    principals: &[String],
) -> Result<(), ApiError> {
    // The apps they authorized, and the calls of those apps that wait for an answer.
    let apps: Vec<Uuid> = sql::query_scalar(
        "SELECT id FROM hub_connections WHERE org_id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(org_id)
    .bind(user)
    .fetch_all(&mut *c)
    .await?;
    for app in apps {
        crate::hub_connections::revoke(c, app).await?;
    }
    sql::query(
        "UPDATE hub_call_approvals SET state = 'expired' WHERE org_id = $1 AND user_id = $2 AND state = 'open'",
    )
    .bind(org_id)
    .bind(user)
    .execute(&mut *c)
    .await?;
    sql::query(
        "UPDATE mcp_clients SET revoked_at = now() \
         WHERE org_id = $1 AND principal = ANY($2) AND revoked_at IS NULL",
    )
    .bind(org_id)
    .bind(principals)
    .execute(&mut *c)
    .await?;
    crate::secret_changes::withdraw_all_of(c, org_id, user).await?;
    crate::api::members::end_membership(
        c,
        org_id,
        user,
        ls_audit::Actor::User(user),
        &audit::member_left(user, org_id),
    )
    .await
}

/// Why the build does not let the bound workspace be deleted now, if so (`workspace_deletion_blocked()`, migration 0193).
async fn deletion_blocked(c: &mut PgConnection) -> Result<Option<String>, ApiError> {
    Ok(sql::query_scalar("SELECT workspace_deletion_blocked()")
        .fetch_one(&mut *c)
        .await?)
}

/// Marks the bound workspace deleted by `by`: from now on no request can act in it, and it is erased in
/// [`UNDO_DAYS`] days. `with_user` is set when it goes with its only member's account. Open invites and MCP clients are
/// revoked, because they are accepted or used without binding the workspace first. `409` when the build says it cannot go
/// now.
pub async fn delete_workspace(
    c: &mut PgConnection,
    org_id: Uuid,
    by: Uuid,
    with_user: Option<Uuid>,
) -> Result<(), ApiError> {
    if let Some(why) = deletion_blocked(c).await? {
        return Err(ApiError::conflict(why));
    }
    for statement in [
        "UPDATE invites SET revoked_at = now() \
         WHERE org_id = $1 AND accepted_at IS NULL AND revoked_at IS NULL",
        "UPDATE mcp_clients SET revoked_at = now() WHERE org_id = $1 AND revoked_at IS NULL",
    ] {
        sql::query(statement).bind(org_id).execute(&mut *c).await?;
    }
    sql::query(
        "UPDATE orgs SET deleted_at = now(), erase_after = now() + make_interval(days => $2), \
                         deleted_with_user = $3 \
          WHERE id = $1",
    )
    .bind(org_id)
    .bind(UNDO_DAYS)
    .bind(with_user)
    .execute(&mut *c)
    .await?;
    audit::append(c, org_id, &audit::org_deleted(by, org_id)).await?;
    Ok(())
}

/// Brings the bound workspace back. A member who is deleting their own account meanwhile does not come back with it.
/// `409` when its time has passed.
pub async fn restore_workspace(
    c: &mut PgConnection,
    org_id: Uuid,
    by: Uuid,
) -> Result<(), ApiError> {
    let gone: Vec<Uuid> = sql::query_scalar(
        "SELECT u.id FROM users u JOIN memberships m ON m.user_id = u.id AND m.org_id = $1 \
          WHERE u.erase_after IS NOT NULL AND u.id <> $2 ORDER BY u.id",
    )
    .bind(org_id)
    .bind(by)
    .fetch_all(&mut *c)
    .await?;
    for user in gone {
        crate::api::members::end_membership(
            c,
            org_id,
            user,
            ls_audit::Actor::User(by),
            &audit::member_left(user, org_id),
        )
        .await?;
    }
    let back = sql::query(
        "UPDATE orgs SET deleted_at = NULL, erase_after = NULL, deleted_with_user = NULL, updated_at = now() \
          WHERE id = $1 AND deleted_at IS NOT NULL AND erased_at IS NULL AND erase_after > now()",
    )
    .bind(org_id)
    .execute(&mut *c)
    .await?
    .rows_affected();
    if back == 0 {
        return Err(ApiError::conflict(
            "This workspace can no longer be brought back.",
        ));
    }
    audit::append(c, org_id, &audit::org_restored(by, org_id)).await?;
    Ok(())
}
