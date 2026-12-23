//! `locksmith sign-in-rules reset` (decision MF-8): the way back in for a self-hosted install that requires email
//! codes and lost its mail server. Run on the server with the owner database URL, so only whoever runs the install
//! can use it.
//!
//! In one transaction it turns every sign-in method back on and stops requiring a code in every workspace, and turns
//! off every user's own "ask for a code" setting and removes every authenticator app. Each workspace it changed gets `org.sign_in_rules_reset`, and each
//! user whose setting it turned off gets `auth.email_code.switched` (off) in their own account log, both with the
//! `server_command` service as the actor.
//!
//! A paid build adds what it keeps itself, such as a workspace's IP allowlist, with [`register_extra`].

use std::collections::HashSet;
use std::pin::Pin;
use std::sync::OnceLock;
use std::time::Duration;

use sqlx_postgres::{PgConnectOptions, PgPoolOptions};
use uuid::Uuid;

use crate::audit;
use crate::db::sql::{self, PgConnection};

/// What a reset changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reset {
    /// Workspaces whose rules were not the defaults.
    pub workspaces: usize,
    /// Users who had asked for a code at every sign-in.
    pub users: usize,
    /// Users whose authenticator app was removed.
    pub authenticators: usize,
}

/// The boxed answer of an [`ExtraReset`].
pub type ExtraFuture<'a> = Pin<Box<dyn Future<Output = Result<bool, sql::Error>> + Send + 'a>>;

/// A paid build's part of the reset, for one workspace: `true` when it changed something. It runs in the command's
/// transaction as the database owner, bound to the workspace, and writes its own audit event
/// ([`crate::audit::append`]).
pub type ExtraReset = for<'a> fn(&'a mut PgConnection, Uuid) -> ExtraFuture<'a>;

static EXTRA: OnceLock<ExtraReset> = OnceLock::new();

/// Adds a paid build's part of the reset, once per process. `false` when one was already added.
pub fn register_extra(extra: ExtraReset) -> bool {
    EXTRA.set(extra).is_ok()
}

/// Reset the sign-in rules of every workspace and every user's own setting. Logs no connection details.
pub async fn run(owner: PgConnectOptions) -> Result<Reset, sql::Error> {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(owner)
        .await?;
    let result = async {
        let mut tx = pool.begin().await?;
        let reset = reset_in(&mut tx).await?;
        tx.commit().await?;
        Ok(reset)
    }
    .await;
    pool.close().await;
    result
}

async fn bind_org(c: &mut PgConnection, org_id: Uuid) -> Result<(), sql::Error> {
    sql::query("SELECT set_config('app.org_id', $1, true)")
        .bind(org_id.to_string())
        .execute(c)
        .await?;
    Ok(())
}

async fn reset_in(c: &mut PgConnection) -> Result<Reset, sql::Error> {
    let orgs: Vec<Uuid> = sql::query_scalar(
        "UPDATE orgs SET allow_password = true, allow_google = true, allow_github = true, \
         require_email_code = false \
         WHERE deleted_at IS NULL \
           AND NOT (allow_password AND allow_google AND allow_github AND NOT require_email_code) \
         RETURNING id",
    )
    .fetch_all(&mut *c)
    .await?;
    for &org_id in &orgs {
        bind_org(c, org_id).await?;
        audit::append(c, org_id, &audit::org_sign_in_rules_reset(org_id)).await?;
    }
    let mut changed: HashSet<Uuid> = orgs.into_iter().collect();
    if let Some(extra) = EXTRA.get() {
        let all: Vec<Uuid> = sql::query_scalar("SELECT id FROM orgs WHERE deleted_at IS NULL")
            .fetch_all(&mut *c)
            .await?;
        for org_id in all {
            bind_org(c, org_id).await?;
            if extra(c, org_id).await? {
                changed.insert(org_id);
            }
        }
    }
    let users: Vec<Uuid> = sql::query_scalar(
        "UPDATE users SET email_code_on = false WHERE email_code_on RETURNING id",
    )
    .fetch_all(&mut *c)
    .await?;
    for &user_id in &users {
        crate::db::bind_account(c, user_id).await?;
        audit::append_account(c, user_id, &audit::email_code_switched_by_server(user_id)).await?;
    }
    let with_app: Vec<Uuid> =
        sql::query_scalar("SELECT user_id FROM authenticators WHERE removed_at IS NULL")
            .fetch_all(&mut *c)
            .await?;
    let mut authenticators = 0;
    for &user_id in &with_app {
        crate::db::bind_account(c, user_id).await?;
        if crate::authenticator::remove_in(c, user_id).await? {
            authenticators += 1;
            audit::append_account(c, user_id, &audit::authenticator_removed_by_server(user_id))
                .await?;
        }
    }
    Ok(Reset {
        workspaces: changed.len(),
        users: users.len(),
        authenticators,
    })
}
