//! Fan-out from committed ledger rows (N1 decision 1).
//!
//! Per org: read `audit_events` after the cursor, keep the notifiable kinds, resolve recipients
//! from the rules matrix, write one inbox row per recipient and a delivery row per channel, and
//! advance the cursor, all in one transaction. A rerun never duplicates, and a request that
//! rolled back (whose ledger row never committed) notifies nobody.
//!
//! It runs shortly after a change that may notify someone (`live::notify_on_change`), when someone
//! reads their inbox (which suits a process that sleeps between requests), and every minute in a
//! long-running server.

use std::collections::{BTreeMap, HashSet};

use time::OffsetDateTime;
use uuid::Uuid;

use super::{ActorType, Channel, Kind, Payload, PayloadActor, iso_millis};
use crate::db::sql::{self, PgConnection, Row};
use crate::db::{Database, OrgDeleted};
use crate::live::{self, Topic};
use crate::problem::db_error_type;

mod audience;
mod payload;

pub(crate) use audience::*;
pub(crate) use payload::*;

/// Ledger rows read per org and pass.
const BATCH: i64 = 500;

/// How far a pass over one org got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reached {
    /// The end of its ledger.
    End,
    /// Not the end: more rows than one pass reads, another pass at work, or a failure. Run it again.
    Part,
    /// The org is deleted. It keeps its rows, and so its cursor, until the retention purge, but nobody in it is told
    /// anything any more. That is no failure, so nothing is logged.
    Deleted,
}

/// One org, in its own committed transaction. A failure is logged by name and never returned:
/// one org's failure must not stop the others or a request, and no row data is logged.
pub async fn run_org(db: &Database, org_id: Uuid, email: bool) -> Reached {
    let done: Result<Reached, sql::Error> = db
        .with_org(org_id, move |c| {
            Box::pin(async move { process_org(c, org_id, email).await })
        })
        .await;
    match done {
        Ok(reached) => reached,
        Err(sql::Error::Configuration(e)) if e.is::<OrgDeleted>() => Reached::Deleted,
        Err(e) => {
            tracing::error!(org_id = %org_id, error.type = %db_error_type(&e), "notify.fanout failed for one org");
            Reached::Part
        }
    }
}

struct Rule {
    kind: String,
    channel: Channel,
    /// `None`: the org's owners.
    user: Option<Uuid>,
}

/// `email`: whether this deployment can send email. Without a mail transport no email delivery
/// row is written.
async fn process_org(
    c: &mut PgConnection,
    org_id: Uuid,
    email: bool,
) -> Result<Reached, sql::Error> {
    let cursor: Option<i64> =
        // SKIP LOCKED: when another pass holds the cursor it is doing this work, so an inbox read
        // does not queue behind it until the request times out (408).
        sql::query_scalar(
            "SELECT last_seq FROM notification_cursors WHERE org_id = $1 FOR UPDATE SKIP LOCKED",
        )
            .bind(org_id)
            .fetch_optional(&mut *c)
            .await?;
    let Some(cursor) = cursor else {
        // The other pass may have read the ledger before the event this one was started for.
        return Ok(Reached::Part);
    };
    // Agent sign-ins that end soon are written to the ledger here, so this pass tells their people.
    crate::api::agent_sign_in::remind_due(&mut *c, org_id).await?;
    // So are API keys that end soon.
    crate::api::api_keys::remind_due(&mut *c, org_id).await?;
    // Held-call requests nobody answered in time end here, so the person who asked hears it.
    crate::api::mcp_servers::held::expire_due(&mut *c, org_id).await?;
    crate::api::agent_approvals::expire_due(&mut *c, org_id).await?;
    crate::hub_approvals::expire_due(&mut *c, org_id).await?;
    crate::secret_changes::expire_due(&mut *c).await?;
    crate::api::access_requests::expire_due(&mut *c, org_id).await?;
    // Requests a user's manager has not answered go to the others who may.
    crate::api::access_requests::ask_others_due(&mut *c, org_id).await?;
    // Sign-ins to a provider that nobody finished end here too, and their code verifier goes.
    crate::api::integration_oauth::expire_due(&mut *c, org_id).await?;
    let events = sql::query(
        "SELECT seq, kind, actor, target, outcome, attrs::text AS attrs, at FROM audit_events \
         WHERE org_id = $1 AND seq > $2 ORDER BY seq LIMIT $3",
    )
    .bind(org_id)
    .bind(cursor)
    .bind(BATCH)
    .fetch_all(&mut *c)
    .await?;
    let Some(last) = events.last() else {
        return Ok(Reached::End);
    };
    let last_seq: i64 = last.try_get("seq")?;

    let rules: Vec<Rule> = sql::query(
        "SELECT kind, channel, audience, audience_user_id FROM notification_rules \
         WHERE org_id = $1 AND enabled ORDER BY kind, channel",
    )
    .bind(org_id)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .filter_map(|r| {
        let channel = Channel::parse(r.try_get::<&str, _>("channel").ok()?)?;
        let owners = r.try_get::<&str, _>("audience").ok()? == "owner";
        let user: Option<Uuid> = r.try_get("audience_user_id").ok()?;
        // A `user` rule always names someone (a table constraint).
        (owners || user.is_some()).then_some(Rule {
            kind: r.try_get("kind").ok()?,
            channel,
            user: if owners { None } else { user },
        })
    })
    .collect();
    let memberships: Vec<(Uuid, String)> =
        sql::query_as("SELECT user_id, role FROM memberships WHERE org_id = $1 ORDER BY user_id")
            .bind(org_id)
            .fetch_all(&mut *c)
            .await?;
    let owners: Vec<Uuid> = memberships
        .iter()
        .filter(|(_, role)| role == "owner")
        .map(|(id, _)| *id)
        .collect();
    // Some kinds need a fix only an admin can make, so admins are told with the owners.
    let owners_and_admins: Vec<Uuid> = memberships
        .iter()
        .filter(|(_, role)| role == "owner" || role == "admin")
        .map(|(id, _)| *id)
        .collect();
    let members: HashSet<Uuid> = memberships.iter().map(|(id, _)| *id).collect();

    for ev in &events {
        let Some(kind) = Kind::parse(ev.try_get("kind")?) else {
            continue;
        };
        if is_told_otherwise(&mut *c, org_id, kind, ev).await? {
            continue;
        }
        // Kinds about one request or one agent reach only the people it concerns; a rule naming
        // someone else reaches nobody, so a rule can never read another person's request.
        let scoped = scoped_audience(&mut *c, org_id, kind, ev, &owners_and_admins).await?;
        let mut recipients: BTreeMap<Uuid, Vec<Channel>> = BTreeMap::new();
        for rule in rules.iter().filter(|r| r.kind == kind.as_str()) {
            // Slack waits for a sealed webhook (N1 group 7).
            if rule.channel == Channel::Slack || (rule.channel == Channel::Email && !email) {
                continue;
            }
            let users = match (rule.user, &scoped) {
                (Some(user), Some(scoped)) => {
                    scoped.iter().copied().filter(|u| *u == user).collect()
                }
                (None, Some(scoped)) => scoped.clone(),
                (Some(user), None) => std::slice::from_ref(&user).to_vec(),
                (None, None)
                    if matches!(
                        kind,
                        Kind::McpServerNeedsAttention
                            | Kind::McpServerReconnected
                            | Kind::SyncFailing
                            | Kind::LeaseCleanupFailed
                            | Kind::NotificationChannelFailing
                            | Kind::ScimNeedsAttention
                            | Kind::SsoNeedsAttention
                    ) =>
                {
                    owners_and_admins.clone()
                }
                (None, None) => owners.clone(),
            };
            // Only people still in the org; a rule naming someone who left reaches nobody.
            for user in users.into_iter().filter(|u| members.contains(u)) {
                let channels = recipients.entry(user).or_default();
                if !channels.contains(&rule.channel) {
                    channels.push(rule.channel);
                }
            }
        }
        if kind.always_told() {
            // On every channel this deployment has; no rule adds to it or takes from it.
            recipients = scoped
                .as_ref()
                .unwrap_or(&owners)
                .iter()
                .filter(|u| members.contains(u))
                .map(|user| {
                    let mut channels = vec![Channel::Inbox];
                    if email {
                        channels.push(Channel::Email);
                    }
                    (*user, channels)
                })
                .collect();
        }
        if recipients.is_empty() {
            continue;
        }
        let payload = payload(&mut *c, org_id, kind, ev, Users::ByEmail).await?;
        let stored = serde_json::to_string(&payload).map_err(|e| sql::Error::Encode(e.into()))?;
        for (user, channels) in recipients {
            let id: Uuid = sql::query_scalar(
                "INSERT INTO notifications (org_id, user_id, kind, payload) \
                 VALUES ($1, $2, $3, $4::jsonb) RETURNING id",
            )
            .bind(org_id)
            .bind(user)
            .bind(kind.as_str())
            .bind(&stored)
            .fetch_one(&mut *c)
            .await?;
            live::note_user(org_id, user, Topic::Inbox);
            for channel in channels {
                // The inbox row is its own delivery; email waits for the delivery pass.
                let state = if channel == Channel::Inbox {
                    "sent"
                } else {
                    "pending"
                };
                sql::query(
                    "INSERT INTO notification_deliveries (org_id, notification_id, channel, state) \
                     VALUES ($1, $2, $3, $4)",
                )
                .bind(org_id)
                .bind(id)
                .bind(channel.as_str())
                .bind(state)
                .execute(&mut *c)
                .await?;
            }
        }
    }
    sql::query("UPDATE notification_cursors SET last_seq = $2 WHERE org_id = $1")
        .bind(org_id)
        .bind(last_seq)
        .execute(&mut *c)
        .await?;
    Ok(if events.len() < BATCH as usize {
        Reached::End
    } else {
        Reached::Part
    })
}

/// A ledger reference (`user:<id>`, `agent:<id>`, `service:<code>`, ...), lowercased.
pub(super) fn parse_ref(reference: Option<&str>) -> Option<(String, String)> {
    let (kind, id) = reference?.split_once(':')?;
    let kind = kind.to_ascii_lowercase();
    let known = [
        "user",
        "agent",
        "service",
        "serviceaccount",
        "org",
        "grant",
        "secret",
        "workload",
    ];
    let plain = (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    (known.contains(&kind.as_str()) && plain).then(|| (kind, id.to_ascii_lowercase()))
}

/// The secret an event is about, when its target is one.
pub(super) fn secret_target(target: &Option<(String, String)>) -> Option<Uuid> {
    match target {
        Some((kind, id)) if kind == "secret" => Uuid::try_parse(id).ok(),
        _ => None,
    }
}

/// The project a stored secret is in.
pub(super) async fn project_of_secret(
    c: &mut PgConnection,
    org_id: Uuid,
    secret: Uuid,
) -> Result<Option<Uuid>, sql::Error> {
    sql::query_scalar("SELECT project_id FROM secrets WHERE org_id = $1 AND id = $2")
        .bind(org_id)
        .bind(secret)
        .fetch_optional(c)
        .await
}

/// How a payload names users.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Users {
    /// By email: the inbox and email, which only members of the workspace read.
    ByEmail,
    /// By display name, never an email: a chat channel, which may have guests from other companies.
    ByDisplayName,
}

/// A user's name, visible while they are a member of the bound org (migration 0025).
async fn user_name(
    c: &mut PgConnection,
    id: Uuid,
    users: Users,
) -> Result<Option<String>, sql::Error> {
    let row: Option<(Option<String>, Option<String>)> =
        sql::query_as("SELECT email, display_name FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(c)
            .await?;
    Ok(row.and_then(|(email, display_name)| match users {
        Users::ByEmail => email,
        // Some sign-in providers fill the display name with the email.
        Users::ByDisplayName => display_name.filter(|n| !n.contains('@')),
    }))
}

#[cfg(test)]
mod tests;
