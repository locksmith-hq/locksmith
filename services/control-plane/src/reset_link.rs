//! `locksmith password-reset-link <email>`: a password reset link for a user of a self-hosted install, made on the
//! server (migration 0063, [`crate::api`] `password_reset`). It is the way back in for an owner who forgot their
//! password when the install sends no email and there is no other owner or admin to make one. Run on the server with
//! the owner database URL, so only whoever runs the install can use it.
//!
//! The link works once, for 24 hours, and ends the user's older links. The workspace gets
//! `auth.password_reset.link_made` with the `server_command` service as the actor.

use std::time::Duration;

use sqlx_postgres::{PgConnectOptions, PgPoolOptions};
use uuid::Uuid;

use crate::audit;
use crate::db::sql;
use crate::invite_token::InviteToken;

/// How long a link made on the server works.
const LIFE_HOURS: i32 = 24;

/// Why no link was made.
#[derive(Debug)]
pub enum ResetLinkError {
    /// The install has no workspace yet: use the setup link.
    NoWorkspace,
    /// No member of the workspace has this email.
    NoSuchUser,
    /// The random source failed.
    Random,
    Db(sql::Error),
}

impl std::fmt::Display for ResetLinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoWorkspace => {
                f.write_str("this install has no workspace yet: open the setup link from the logs")
            }
            Self::NoSuchUser => f.write_str("no member of the workspace has this email"),
            Self::Random => f.write_str("the random source failed"),
            Self::Db(e) => write!(f, "{e}"),
        }
    }
}

impl From<sql::Error> for ResetLinkError {
    fn from(e: sql::Error) -> Self {
        Self::Db(e)
    }
}

/// Make a link for the member with `email` and return it, `<console>/#/reset/<token>`. Logs no connection details.
pub async fn run(
    owner: PgConnectOptions,
    email: &str,
    console: &str,
) -> Result<String, ResetLinkError> {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(owner)
        .await?;
    let email = email.trim().to_lowercase();
    let result = async {
        let mut tx = pool.begin().await?;
        let org_id: Uuid = sql::query_scalar("SELECT install_workspace()")
            .fetch_optional(&mut *tx)
            .await?
            .flatten()
            .ok_or(ResetLinkError::NoWorkspace)?;
        sql::query("SELECT set_config('app.org_id', $1, true)")
            .bind(org_id.to_string())
            .execute(&mut *tx)
            .await?;
        let user: Uuid = sql::query_scalar(
            "SELECT u.id FROM memberships m JOIN users u ON u.id = m.user_id \
             WHERE m.org_id = $1 AND lower(u.email) = $2 ORDER BY u.id LIMIT 1",
        )
        .bind(org_id)
        .bind(&email)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(ResetLinkError::NoSuchUser)?;
        let (token, hash) = InviteToken::mint().ok_or(ResetLinkError::Random)?;
        sql::query(
            "UPDATE password_resets SET expires_at = now() \
             WHERE org_id = $1 AND user_id = $2 AND used_at IS NULL AND expires_at > now()",
        )
        .bind(org_id)
        .bind(user)
        .execute(&mut *tx)
        .await?;
        sql::query(
            "INSERT INTO password_resets (org_id, user_id, token_hash, expires_at) \
             VALUES ($1, $2, $3, now() + make_interval(hours => $4))",
        )
        .bind(org_id)
        .bind(user)
        .bind(hash.as_slice())
        .bind(LIFE_HOURS)
        .execute(&mut *tx)
        .await?;
        audit::append(
            &mut tx,
            org_id,
            &audit::password_reset_link_made_on_server(org_id, user),
        )
        .await?;
        tx.commit().await?;
        Ok(format!(
            "{}/#/reset/{}",
            console.trim_end_matches('/'),
            token.link_text()
        ))
    }
    .await;
    pool.close().await;
    result
}
