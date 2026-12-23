//! Email delivery (N1 task 5.1).
//!
//! Claims an org's pending email rows that are due (`FOR UPDATE SKIP LOCKED`, then a short
//! claim, so two processes never send the same row), writes each email and hands it to the
//! mailer, then records a fixed outcome. Retries with backoff up to [`MAX_ATTEMPTS`]; the final
//! failure appends one `notification.delivery_failed` ledger event in the same transaction that
//! marks the row. Everything about it lives in the database, so it works the same in a process
//! that sleeps between requests and in a long-running server.

use time::OffsetDateTime;
use uuid::Uuid;

use super::Payload;
use super::email;
use super::mailer::{MailError, MailErrorCode, Mailer, OutboundMail};
use crate::audit;
use crate::db::sql::{self, Row};
use crate::db::{Database, OrgDeleted};
use crate::problem::db_error_type;

/// Final failure after this many tries (N1 decision 7).
pub const MAX_ATTEMPTS: i32 = 5;
/// Emails per org per minute (N1 risks); the rest wait for the next minute.
const ORG_CAP_PER_MINUTE: i64 = 60;
/// Deliveries claimed per org and pass, so a request that delivers on the way stays quick.
const BATCH: i64 = 20;
/// A claimed delivery is not tried by anyone else for this long (a process that dies mid-send
/// frees it).
const CLAIM_SECONDS: f64 = 120.0;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    pub sent: u32,
    pub retried: u32,
    pub failed: u32,
}

/// Seconds before try `attempts + 1`: 30 s, then 1, 2 and 4 minutes.
fn backoff_seconds(attempts: i32) -> f64 {
    30.0 * f64::from(1u32 << (attempts.clamp(1, 16) - 1))
}

struct Claimed {
    id: Uuid,
    attempts: i32,
    payload: Option<Payload>,
    /// The recipient's verified address. A recipient who left the org is no longer visible
    /// (migration 0025): the row then has no address.
    to: Option<String>,
    workspace: String,
    /// The recipient's saved IANA zone, which the email shows times in (GMT when null).
    time_zone: Option<String>,
}

/// One org's due email deliveries. Never fails: a failure is logged by name only.
pub async fn deliver_org(
    db: &Database,
    org_id: Uuid,
    mailer: &dyn Mailer,
    console_url: Option<&str>,
) -> Outcome {
    let mut out = Outcome::default();
    if let Err(e) = run(db, org_id, mailer, console_url, &mut out).await {
        tracing::error!(org_id = %org_id, error.type = %db_error_type(&e), "notify.deliver failed for one org");
    }
    if out != Outcome::default() {
        tracing::info!(
            org_id = %org_id,
            channel = "email",
            sent = out.sent,
            retried = out.retried,
            failed = out.failed,
            "notify.deliver"
        );
    }
    out
}

/// When the org's next email may be due; `None` when none waits or the org is deleted.
pub async fn next_due(db: &Database, org_id: Uuid) -> Result<Option<OffsetDateTime>, sql::Error> {
    let due = db
        .with_org(org_id, move |c| {
            Box::pin(async move {
                sql::query_scalar(
                    "SELECT min(next_attempt_at) FROM notification_deliveries \
                     WHERE org_id = $1 AND channel = 'email' AND state = 'pending'",
                )
                .bind(org_id)
                .fetch_one(c)
                .await
            })
        })
        .await;
    match due {
        Err(sql::Error::Configuration(e)) if e.is::<OrgDeleted>() => Ok(None),
        due => due,
    }
}

async fn run(
    db: &Database,
    org_id: Uuid,
    mailer: &dyn Mailer,
    console_url: Option<&str>,
    out: &mut Outcome,
) -> Result<(), sql::Error> {
    for row in claim(db, org_id).await? {
        let attempts = row.attempts + 1;
        let (Some(payload), Some(to)) = (&row.payload, row.to) else {
            finish(db, org_id, row.id, attempts, MailErrorCode::NoRecipient).await?;
            out.failed += 1;
            continue;
        };
        let mail = email::render(
            payload,
            &row.workspace,
            row.time_zone.as_deref(),
            console_url,
        );
        let sent = mailer
            .send(&OutboundMail {
                to,
                subject: mail.subject,
                html: mail.html,
                text: mail.text,
                idempotency_key: row.id.to_string(),
                inline: mail.inline,
            })
            .await;
        match sent {
            Ok(()) => {
                record(db, org_id, row.id, "sent", attempts, None, None).await?;
                out.sent += 1;
            }
            Err(MailError { code, permanent }) if permanent || attempts >= MAX_ATTEMPTS => {
                finish(db, org_id, row.id, attempts, code).await?;
                out.failed += 1;
            }
            Err(MailError { code, .. }) => {
                let retry_in = Some(backoff_seconds(attempts));
                record(
                    db,
                    org_id,
                    row.id,
                    "pending",
                    attempts,
                    Some(code),
                    retry_in,
                )
                .await?;
                out.retried += 1;
            }
        }
    }
    Ok(())
}

async fn claim(db: &Database, org_id: Uuid) -> Result<Vec<Claimed>, sql::Error> {
    db.with_org(org_id, move |c| {
        Box::pin(async move {
            let recent: i64 = sql::query_scalar(
                "SELECT count(*) FROM notification_deliveries \
                 WHERE org_id = $1 AND channel = 'email' AND sent_at > now() - interval '1 minute'",
            )
            .bind(org_id)
            .fetch_one(&mut *c)
            .await?;
            let room = BATCH.min(ORG_CAP_PER_MINUTE - recent);
            if room <= 0 {
                return Ok(Vec::new());
            }
            let rows = sql::query(
                "SELECT d.id, d.attempts, n.payload::text AS payload, u.email, \
                 coalesce(u.email_verified, false) AS verified, u.time_zone, o.name AS workspace \
                 FROM notification_deliveries d \
                 JOIN notifications n ON n.id = d.notification_id \
                 JOIN orgs o ON o.id = d.org_id \
                 LEFT JOIN users u ON u.id = n.user_id \
                 WHERE d.org_id = $1 AND d.channel = 'email' AND d.state = 'pending' \
                   AND d.next_attempt_at <= now() \
                 ORDER BY d.created_at, d.id LIMIT $2 FOR UPDATE OF d SKIP LOCKED",
            )
            .bind(org_id)
            .bind(room)
            .fetch_all(&mut *c)
            .await?;
            let claimed = rows
                .iter()
                .map(|r| {
                    let verified: bool = r.try_get("verified")?;
                    let email: Option<String> = r.try_get("email")?;
                    Ok(Claimed {
                        id: r.try_get("id")?,
                        attempts: r.try_get("attempts")?,
                        // Re-read through the allow-list: anything else is not sent.
                        payload: serde_json::from_str(r.try_get("payload")?).ok(),
                        to: email.filter(|e| verified && !e.is_empty()),
                        workspace: r.try_get("workspace")?,
                        time_zone: r.try_get("time_zone")?,
                    })
                })
                .collect::<Result<Vec<_>, sql::Error>>()?;
            if !claimed.is_empty() {
                let ids: Vec<Uuid> = claimed.iter().map(|r| r.id).collect();
                sql::query(
                    "UPDATE notification_deliveries \
                     SET next_attempt_at = now() + make_interval(secs => $2) \
                     WHERE org_id = $1 AND id = ANY($3)",
                )
                .bind(org_id)
                .bind(CLAIM_SECONDS)
                .bind(ids)
                .execute(&mut *c)
                .await?;
            }
            Ok(claimed)
        })
    })
    .await
}

async fn record(
    db: &Database,
    org_id: Uuid,
    id: Uuid,
    state: &'static str,
    attempts: i32,
    code: Option<MailErrorCode>,
    retry_in: Option<f64>,
) -> Result<(), sql::Error> {
    db.with_org(org_id, move |c| {
        Box::pin(async move {
            sql::query(
                "UPDATE notification_deliveries SET state = $3, attempts = $4, last_error_code = $5, \
                 sent_at = CASE WHEN $3 = 'sent' THEN now() ELSE sent_at END, \
                 next_attempt_at = CASE WHEN $6::float8 IS NULL THEN next_attempt_at \
                                        ELSE now() + make_interval(secs => $6) END \
                 WHERE org_id = $1 AND id = $2",
            )
            .bind(org_id)
            .bind(id)
            .bind(state)
            .bind(attempts)
            .bind(code.map(MailErrorCode::as_str))
            .bind(retry_in)
            .execute(c)
            .await
            .map(|_| ())
        })
    })
    .await
}

/// Marks the row failed and appends the one ledger event, together.
async fn finish(
    db: &Database,
    org_id: Uuid,
    id: Uuid,
    attempts: i32,
    code: MailErrorCode,
) -> Result<(), sql::Error> {
    db.with_org(org_id, move |c| {
        Box::pin(async move {
            sql::query(
                "UPDATE notification_deliveries \
                 SET state = 'failed', attempts = $3, last_error_code = $4 \
                 WHERE org_id = $1 AND id = $2",
            )
            .bind(org_id)
            .bind(id)
            .bind(attempts)
            .bind(code.as_str())
            .execute(&mut *c)
            .await?;
            let event = audit::notification_delivery_failed(org_id, code.reason());
            audit::append(c, org_id, &event).await.map(|_| ())
        })
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_longer_before_each_retry() {
        let waits: Vec<f64> = (1..MAX_ATTEMPTS).map(backoff_seconds).collect();
        assert_eq!(waits, [30.0, 60.0, 120.0, 240.0]);
        assert_eq!(backoff_seconds(0), 30.0);
    }
}
