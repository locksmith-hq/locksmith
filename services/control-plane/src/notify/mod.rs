//! Notifications (N1): what is worth telling an owner about, who is told, and the words.
//!
//! [`fanout`] turns committed ledger rows into inbox rows and pending deliveries, [`delivery`]
//! sends the pending email through a [`mailer`], [`email`] writes that email, and the handlers
//! are in `api::notifications`. Everything a notification says comes from the allow-listed
//! [`Payload`]: typed ledger columns and names looked up by id, never a copy of an event body,
//! so no secret value can reach an inbox or an email.

pub mod account;
#[cfg(test)]
mod catalog;
pub mod channel;
pub mod delivery;
pub mod email;
pub mod fanout;
pub mod mailer;
pub mod told;

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::db::Database;
use crate::db::sql;

mod describe;
mod kinds;

pub use describe::*;
pub use kinds::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    Inbox,
    Email,
    Slack,
}

impl Channel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inbox => "inbox",
            Self::Email => "email",
            Self::Slack => "slack",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Self::Inbox, Self::Email, Self::Slack]
            .into_iter()
            .find(|c| c.as_str() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ActorType {
    User,
    Agent,
    /// Locksmith itself, or a service account (a CI job, a server or Terraform): the name says which.
    Service,
}

/// Who acted: a person (their email), an agent or a service account (its name) or Locksmith itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PayloadActor {
    #[serde(rename = "type")]
    pub kind: ActorType,
    pub id: String,
    pub name: String,
}

/// The allow-listed payload (N1 decision 6). Adding a field is a reviewed act: a stored payload
/// with any other field is not shown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Payload {
    pub kind: Kind,
    pub actor: Option<PayloadActor>,
    /// What it acted on, by name (an agent's name), or null when the org itself was the target.
    pub object_name: Option<String>,
    /// How many sessions a revoke-all ended.
    pub count: Option<u64>,
    /// The secret a gateway event was about, by name (`production / STRIPE_KEY`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub secret_name: Option<String>,
    /// The upstream host a gateway event names, when the gateway recorded one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub host: Option<String>,
    /// Why the gateway refused a request: what refused it (`rate_limited`, `approval_required`), else the ledger's
    /// outcome code (`no_grant`, `denied`, `denied_address`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub reason: Option<String>,
    /// A hold's key (`billing.suspension`), for `workspace.held` and `workspace.released`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub hold: Option<String>,
    /// What a hold stops: `changes`, `agents`, `relay`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub stops: Option<Vec<String>>,
    /// RFC 3339, UTC.
    pub occurred_at: String,
    /// A console route (`#/...` without the hash), never an external URL.
    pub link: String,
}

/// A time as the console's JavaScript wrote it: `2026-12-03T10:00:00.000Z`.
pub fn iso_millis(at: time::OffsetDateTime) -> String {
    let at = at.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second(),
        at.millisecond()
    )
}

/// Brings one org up to date: fan-out, then the email that is due. Never fails: a failure is
/// logged by name inside each step. Answers how far the fan-out got.
pub async fn catch_up(
    db: &Database,
    org_id: Uuid,
    mailer: Option<&Arc<dyn mailer::Mailer>>,
    console_url: Option<&str>,
) -> fanout::Reached {
    let reached = fanout::run_org(db, org_id, mailer.is_some()).await;
    if let (Some(mailer), true) = (mailer, reached != fanout::Reached::Deleted) {
        crate::api::members::remind_invited(db, org_id, mailer.as_ref(), console_url).await;
        delivery::deliver_org(db, org_id, mailer.as_ref(), console_url).await;
    }
    reached
}

/// Orgs one pass brings up to date at the same time.
const PARALLEL: usize = 4;

/// One pass over every org: what a long-running server does every minute, so email goes out
/// while nobody has the console open. (Where the process sleeps between requests, the console's
/// inbox reads do the same per org.)
pub async fn run_all(
    db: &Database,
    mailer: Option<&Arc<dyn mailer::Mailer>>,
    console_url: Option<&str>,
) {
    use futures_util::StreamExt as _;
    // The cursor table is listable with no org bound (migration 0020); everything else needs one.
    let orgs: Result<Vec<Uuid>, sql::Error> = db
        .without_org(|c| {
            Box::pin(async move {
                sql::query_scalar("SELECT org_id FROM notification_cursors ORDER BY org_id")
                    .fetch_all(c)
                    .await
            })
        })
        .await;
    match orgs {
        // Several at a time, so one slow org (a mail server that does not answer) does not hold up the others.
        Ok(orgs) => {
            futures_util::stream::iter(orgs)
                .for_each_concurrent(PARALLEL, |org_id| async move {
                    catch_up(db, org_id, mailer, console_url).await;
                })
                .await;
        }
        Err(e) => tracing::error!(
            error.type = %crate::problem::db_error_type(&e),
            "notify: could not list the orgs"
        ),
    }
}

#[cfg(test)]
mod tests;
