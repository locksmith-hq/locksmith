//! Suspending an account (migration 0201): it is closed to its user until the suspension is lifted.
//!
//! Nothing in the open build suspends one. A service that runs Locksmith for others does, when an account is misused.
//! From then on, everything that acts for the user is refused, whatever the workspace:
//! - every sign-in and every request of theirs, with `403` account-suspended ([`crate::sign_in_policy::resolve_leaving`]);
//! - their API keys, and the apps they authorized ([`crate::users::access_in`], [`crate::hub_connections::load`]), with
//!   the same `403` once the key or token is known to be good ([`refuse`]);
//! - the agents they connected (`agent_refused`, which the gateway reads), which get no token either ([`of_agent`]).
//!
//! Nothing is removed, so lifting it brings all of that back. A service account, or an agent identity, belongs to its
//! workspace and goes on: a workspace is stopped with a hold ([`crate::holds`]).

use uuid::Uuid;

use crate::app::AppState;
use crate::audit;
use crate::db::sql::{self, PgConnection};
use crate::problem::ApiError;

/// Suspends the account of `user`, whose rows the transaction has open ([`crate::db::Database::with_account`]), and
/// signs them out of every device. Whether it was open until now. The caller ends the console's sessions once the
/// transaction has committed ([`end_sessions`]).
pub async fn suspend(
    c: &mut PgConnection,
    user: Uuid,
    by: ls_audit::Actor,
) -> Result<bool, ApiError> {
    let changed = set(c, user, true).await?;
    if changed {
        crate::devices::revoke(c, user, None, None).await?;
        audit::append_account(c, user, &audit::account_suspension(by, true)).await?;
    }
    Ok(changed)
}

/// Opens the account of `user` again. Whether it was suspended.
pub async fn lift(c: &mut PgConnection, user: Uuid, by: ls_audit::Actor) -> Result<bool, ApiError> {
    let changed = set(c, user, false).await?;
    if changed {
        audit::append_account(c, user, &audit::account_suspension(by, false)).await?;
    }
    Ok(changed)
}

async fn set(c: &mut PgConnection, user: Uuid, on: bool) -> Result<bool, ApiError> {
    let changed = sql::query(
        "UPDATE users SET suspended_at = CASE WHEN $2 THEN now() END \
          WHERE id = $1 AND erased_at IS NULL AND (suspended_at IS NOT NULL) <> $2",
    )
    .bind(user)
    .bind(on)
    .execute(&mut *c)
    .await?
    .rows_affected();
    Ok(changed > 0)
}

/// `403` account-suspended if the account of `user` is. For a caller that proved a credential of theirs: a refusal that
/// reads as a bad credential would have them replace a good one.
pub(crate) async fn refuse(c: &mut PgConnection, user: Uuid) -> Result<(), ApiError> {
    let on: bool = sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND suspended_at IS NOT NULL)",
    )
    .bind(user)
    .fetch_one(&mut *c)
    .await?;
    if on {
        return Err(ApiError::account_suspended());
    }
    Ok(())
}

/// Whether the agent is of a person whose account is suspended. An agent identity (no person) never is.
pub(crate) async fn of_agent(c: &mut PgConnection, agent_id: Uuid) -> Result<bool, sql::Error> {
    sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agents a JOIN users u ON u.id = a.owner_user_id \
           WHERE a.id = $1 AND u.suspended_at IS NOT NULL)",
    )
    .bind(agent_id)
    .fetch_one(c)
    .await
}

/// Ends every console session of the user. Every route refuses a suspended user already; this also forgets their
/// tokens.
pub async fn end_sessions(state: &AppState, user: Uuid) -> Result<(), ApiError> {
    crate::api::devices::end_every_session(state, user).await
}
