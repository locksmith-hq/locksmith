//! Decoy secrets (the honey secrets of migration 0021): what happens when something reaches for
//! one. Nothing in the open build makes a decoy; a paid build plants them. Wherever one exists, it
//! is never served: every route that would use or hand on its value refuses it and records who
//! reached for it.

use ls_audit::{Actor, Attrs, Code, Event, Target, attr, kind, outcome};
use uuid::Uuid;

use crate::db::sql::{self, PgConnection};

/// Whether `secret_id` is a decoy of the bound org.
pub async fn is_decoy(c: &mut PgConnection, secret_id: Uuid) -> Result<bool, sql::Error> {
    Ok(
        sql::query_scalar::<_, bool>("SELECT kind = 'honey' FROM secrets WHERE id = $1")
            .bind(secret_id)
            .fetch_optional(c)
            .await?
            .unwrap_or(false),
    )
}

/// How long one alerting trip by one actor stands for every later one: a retry loop is one
/// notification and one hook, though every touch is still counted.
pub const TRIP_QUIET_SECS: i64 = 120;

/// `honey.triggered`: `actor` reached for the decoy `secret_id` through `via` (a ledger kind, or
/// `material`). Refused, always.
pub fn triggered(actor: Actor, secret_id: Uuid, via: Code) -> Event {
    Event {
        kind: kind::HONEY_TRIGGERED,
        actor,
        target: Some(Target::Secret(secret_id)),
        outcome: outcome::DENIED,
        attrs: Attrs::new().code(attr::VIA, via),
    }
}

/// How a route reached for a decoy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Touch {
    /// An agent or a person reached for it (a ledger event that uses the secret, a share): a
    /// touch of its own, always a trip.
    Direct,
    /// A later step of a touch already written (the first-use pin after `relay.attempt`, the
    /// gateway's material fetch): a trip only when nothing named this decoy in the last
    /// [`TRIP_QUIET_SECS`] (by the same actor, with `same_actor`).
    FollowUp { same_actor: bool },
}

/// What [`trip`] wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trip {
    /// The first touch by its actor in [`TRIP_QUIET_SECS`]: notifications and security hooks act
    /// on it.
    Alerting,
    /// A later touch by the same actor inside the quiet window, written with `count` (this touch's
    /// number in the run, 2 and up). It counts as a trip; nothing is notified for it.
    Repeat(i64),
    /// Nothing: a follow-up of a touch already written.
    FollowUp,
}

/// Writes `honey.triggered` in the caller's transaction, so every touch of a decoy is one trip.
///
/// A [`Touch::Direct`] is the alerting trip when its actor has none for this decoy in the last
/// [`TRIP_QUIET_SECS`], or else a repeat carrying `count`: a retry loop is one notification, and
/// every call in it is counted.
pub async fn trip(
    c: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    secret_id: Uuid,
    via: Code,
    touch: Touch,
) -> Result<Trip, sql::Error> {
    let target = Target::Secret(secret_id).to_text();
    if let Touch::FollowUp { same_actor } = touch {
        let recent: bool = sql::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM audit_events WHERE org_id = $1 AND kind = 'honey.triggered' \
             AND target = $2 AND at > now() - make_interval(secs => $3) AND ($4::text IS NULL OR actor = $4))",
        )
        .bind(org_id)
        .bind(&target)
        .bind(TRIP_QUIET_SECS as f64)
        .bind(same_actor.then(|| actor.to_text()))
        .fetch_one(&mut *c)
        .await?;
        if recent {
            return Ok(Trip::FollowUp);
        }
        crate::audit::append(c, org_id, &triggered(actor, secret_id, via)).await?;
        return Ok(Trip::Alerting);
    }
    // The actor's run: its newest alerting trip inside the window, and how many trips since.
    let before: Option<i64> = sql::query_scalar(
        "WITH first AS ( \
           SELECT max(seq) AS seq FROM audit_events WHERE org_id = $1 AND kind = 'honey.triggered' \
           AND target = $2 AND actor = $4 AND at > now() - make_interval(secs => $3) \
           AND NOT (attrs ? 'count')) \
         SELECT (SELECT count(*) FROM audit_events WHERE org_id = $1 AND kind = 'honey.triggered' \
           AND target = $2 AND actor = $4 AND seq >= first.seq) \
         FROM first WHERE first.seq IS NOT NULL",
    )
    .bind(org_id)
    .bind(&target)
    .bind(TRIP_QUIET_SECS as f64)
    .bind(actor.to_text())
    .fetch_optional(&mut *c)
    .await?;
    let mut event = triggered(actor, secret_id, via);
    let wrote = match before {
        None => Trip::Alerting,
        Some(before) => {
            let n = before + 1;
            event.attrs = event.attrs.int(attr::COUNT, n);
            Trip::Repeat(n)
        }
    };
    crate::audit::append(c, org_id, &event).await?;
    Ok(wrote)
}

/// Whether a `honey.triggered` event's stored attributes mark a repeat touch (see [`Trip::Repeat`]).
pub fn is_repeat(attrs: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(attrs)
        .ok()
        .is_some_and(|v| v.get(attr::COUNT.as_str()).is_some())
}
