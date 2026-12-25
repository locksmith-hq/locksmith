//! Erases for good the accounts and workspaces whose time to be brought back has passed ([`crate::account_deletion`]).
//!
//! It runs once a day whatever the retention purge ([`crate::purge`]) is set to: the user was told a date. A server that
//! runs all the time does it itself ([`spawn`]); a build whose process sleeps between requests calls [`run_all`] from a
//! job of its own. What each pass finds is in the database, so a pass that fails or runs twice does no harm: the next
//! one goes on where it stopped.
//!
//! The database functions of migration 0189 do the erasing. They check the dates themselves, and refuse a workspace
//! while any table has no rule for it.

use std::future::Future;
use std::pin::Pin;

use uuid::Uuid;

use crate::app::AppState;
use crate::audit;
use crate::db::sql;
use crate::db::{Database, bind_org};
use crate::issuer_admin::{IssuerAdmin, IssuerAdminError};
use crate::notify::told;
use crate::problem::{ApiError, db_error_type};
use crate::purge::Schedule;

/// Rows removed from each table in one transaction.
const BATCH: i32 = 2_000;
/// Batches of one workspace in one pass; the next pass goes on.
const MAX_BATCHES: usize = 5_000;

/// One of the user's ways to sign in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignIn {
    pub issuer: String,
    pub subject: String,
}

/// The sign-in could not be removed at the issuer now. `reason` is a static label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotRemoved {
    pub reason: &'static str,
}

/// Removes a user's sign-in, with its password, where it is kept. The account is erased only once this succeeded, so a
/// sign-in that is already gone counts as removed, and one kept somewhere this server does not manage (a company's
/// identity provider) is left alone.
pub trait SignInRemover: Send + Sync {
    fn remove<'a>(
        &'a self,
        sign_in: &'a SignIn,
    ) -> Pin<Box<dyn Future<Output = Result<(), NotRemoved>> + Send + 'a>>;
}

impl SignInRemover for IssuerAdmin {
    fn remove<'a>(
        &'a self,
        sign_in: &'a SignIn,
    ) -> Pin<Box<dyn Future<Output = Result<(), NotRemoved>> + Send + 'a>> {
        Box::pin(async move {
            let principal = format!("{}|{}", sign_in.issuer, sign_in.subject);
            match self.delete_user(&principal).await {
                Ok(()) | Err(IssuerAdminError::ForeignPrincipal) => Ok(()),
                Err(e) => Err(NotRemoved { reason: e.reason() }),
            }
        })
    }
}

/// What one pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Pass {
    pub workspaces: usize,
    pub accounts: usize,
    /// Users reminded that a week is left.
    pub reminded: usize,
    /// What could not be done; the next pass tries again.
    pub failed: usize,
}

/// Runs a pass on `schedule`, waiting while `may_run` says no, as [`crate::purge::spawn`] does.
pub fn spawn(
    state: AppState,
    schedule: Schedule,
    may_run: impl Fn() -> bool + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut due = tokio::time::Instant::now() + schedule.first;
        loop {
            tokio::time::sleep_until(due).await;
            while !may_run() {
                tokio::time::sleep(schedule.look).await;
            }
            run_all(&state).await;
            due = tokio::time::Instant::now() + schedule.every;
        }
    })
}

/// Erases what is due and reminds who has a week left. One failure never stops the rest.
pub async fn run_all(state: &AppState) -> Pass {
    let mut pass = Pass::default();
    let db = state.db().for_background();
    let due: Result<Vec<(String, Uuid)>, sql::Error> = db
        .without_org(|c| {
            Box::pin(async move {
                sql::query_as("SELECT what, id FROM erasures_due()")
                    .fetch_all(c)
                    .await
            })
        })
        .await;
    let due = due.unwrap_or_else(|e| {
        tracing::error!(error.type = %db_error_type(&e), "erasure list not read");
        pass.failed += 1;
        Vec::new()
    });
    // Workspaces come first: an account waits for the ones that went with it.
    for (what, id) in due {
        let done = match what.as_str() {
            "workspace" => workspace(&db, id).await.map(|()| pass.workspaces += 1),
            "account" => account(state, &db, id).await.map(|()| pass.accounts += 1),
            _ => remind(state, &db, id).await.map(|()| pass.reminded += 1),
        };
        if let Err(e) = done {
            let (org_id, user_id) = match what.as_str() {
                "workspace" => (Some(id.to_string()), None),
                _ => (None, Some(id.to_string())),
            };
            tracing::error!(
                org_id,
                user_id,
                step = %what,
                error.type = e.error_type(),
                error.source = e.source_line(),
                "erasure failed"
            );
            pass.failed += 1;
        }
    }
    tracing::info!(
        workspaces = pass.workspaces,
        accounts = pass.accounts,
        reminded = pass.reminded,
        failed = pass.failed,
        "erasure finished"
    );
    pass
}

async fn workspace(db: &Database, org_id: Uuid) -> Result<(), ApiError> {
    for _ in 0..MAX_BATCHES {
        let rows: i32 = db
            .without_org(move |c| {
                Box::pin(async move {
                    // Not Database::with_org, which refuses a deleted workspace.
                    bind_org(c, org_id).await?;
                    let rows = sql::query_scalar("SELECT erase_workspace($1)")
                        .bind(BATCH)
                        .fetch_one(&mut *c)
                        .await?;
                    if rows == 0 {
                        audit::append(c, org_id, &audit::org_erased(org_id)).await?;
                    }
                    Ok::<_, ApiError>(rows)
                })
            })
            .await?;
        if rows == 0 {
            return Ok(());
        }
    }
    Err(ApiError::new(
        crate::problem::Kind::Unavailable,
        "the workspace is not fully erased yet",
    ))
}

async fn account(state: &AppState, db: &Database, user: Uuid) -> Result<(), ApiError> {
    let (sign_ins, reader) = db
        .with_account(user, move |c| {
            Box::pin(async move {
                let rows: Vec<(String, String)> = sql::query_as(
                    "SELECT issuer, subject FROM user_identities WHERE user_id = $1 ORDER BY id",
                )
                .bind(user)
                .fetch_all(&mut *c)
                .await?;
                Ok::<_, ApiError>((rows, told::account_reader(c, user).await?))
            })
        })
        .await?;
    // First the sign-in: were the account erased before it, signing in would make a new one.
    if let Some(remover) = state.sign_in_remover() {
        for (issuer, subject) in sign_ins {
            if let Err(e) = remover.remove(&SignIn { issuer, subject }).await {
                return Err(ApiError::new(crate::problem::Kind::Unavailable, e.reason));
            }
        }
    }
    let erased: bool = db
        .with_account(user, |c| {
            Box::pin(async move {
                Ok::<_, ApiError>(
                    sql::query_scalar("SELECT erase_account()")
                        .fetch_one(c)
                        .await?,
                )
            })
        })
        .await?;
    if !erased {
        return Err(ApiError::new(
            crate::problem::Kind::Unavailable,
            "a workspace of the account is not erased yet",
        ));
    }
    if let Some(r) = reader {
        let mail = told::account_erased_mail();
        told::send(state, mail.to(&r.email, format!("account-erased-{user}"))).await;
    }
    Ok(())
}

async fn remind(state: &AppState, db: &Database, user: Uuid) -> Result<(), ApiError> {
    let found = db
        .with_account(user, move |c| {
            Box::pin(async move {
                let at = crate::account_deletion::erase_after(c, user).await?;
                sql::query(
                    "UPDATE users SET erase_reminded_at = now() WHERE id = $1 AND erase_after IS NOT NULL",
                )
                .bind(user)
                .execute(&mut *c)
                .await?;
                Ok::<_, ApiError>(at.zip(told::account_reader(c, user).await?))
            })
        })
        .await?;
    if let Some((at, r)) = found {
        let mail = told::account_reminder_mail(&r, at, state.emailed_console_url());
        let key = format!("account-reminder-{user}-{}", at.unix_timestamp());
        told::send(state, mail.to(&r.email, key)).await;
    }
    Ok(())
}
