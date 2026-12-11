//! The detection pass: read the ledger after the org's detection cursor, count what each rule
//! counts per actor over its window, and append `security.alert` when a count reaches the rule's
//! threshold. Runs in [`crate::notify::catch_up`] before the fan-out, so an alert is notified in
//! the same pass that raised it.

use std::collections::BTreeSet;

use ls_audit::{Actor, Attrs, Event, Target, Text, attr, kind, outcome, service};
use uuid::Uuid;

use super::{Rule, RuleSettings, rule_settings};
use crate::db::Database;
use crate::db::sql::{self, PgConnection, Row};

/// Ledger rows read per org and pass.
const BATCH: i64 = 1_000;

/// One org, in its own committed transaction. A failure is logged by name and never returned,
/// like the fan-out: one org's failure must not stop the others. Returns the alerts written.
pub async fn run_org(db: &Database, org_id: Uuid) -> u64 {
    let written: Result<u64, sql::Error> = db
        .with_org(org_id, move |c| {
            Box::pin(async move { pass(c, org_id).await })
        })
        .await;
    written.unwrap_or_else(|_| {
        tracing::error!("security.detect failed for one org");
        0
    })
}

/// `security.alert`: `rule` saw `count` matching events by `subject` within its window. The
/// target is the agent when the subject is one, else the org.
pub fn alert(org_id: Uuid, settings: &RuleSettings, subject: &str, count: i64) -> Option<Event> {
    let target = match subject.split_once(':') {
        Some(("agent", id)) => Target::Agent(Uuid::try_parse(id).ok()?),
        _ => Target::Org(org_id),
    };
    Some(Event {
        kind: kind::SECURITY_ALERT,
        actor: Actor::Service(service::SECURITY),
        target: Some(target),
        outcome: outcome::OK,
        attrs: Attrs::new()
            .code(attr::RULE, settings.rule.code())
            .int(attr::COUNT, count)
            .int(attr::THRESHOLD, i64::from(settings.threshold))
            .int(attr::WINDOW_MINUTES, i64::from(settings.window_minutes))
            .text(attr::SUBJECT, Text::parse(subject).ok()?),
    })
}

/// Whether a ledger actor is one an alert may be about: a person or an agent, by id.
fn subject(actor: &str) -> Option<&str> {
    let (kind, id) = actor.split_once(':')?;
    (matches!(kind, "agent" | "user") && Uuid::try_parse(id).is_ok()).then_some(actor)
}

async fn pass(c: &mut PgConnection, org_id: Uuid) -> Result<u64, sql::Error> {
    let cursor: Option<Option<i64>> = sql::query_scalar(
        "SELECT detect_seq FROM notification_cursors WHERE org_id = $1 FOR UPDATE",
    )
    .bind(org_id)
    .fetch_optional(&mut *c)
    .await?;
    let Some(cursor) = cursor else {
        return Ok(0);
    };
    let Some(from) = cursor else {
        // First pass: start at the head, so history from before the watch raises nothing.
        sql::query(
            "UPDATE notification_cursors SET detect_seq = \
             (SELECT COALESCE(max(seq), 0) FROM audit_events WHERE org_id = $1) WHERE org_id = $1",
        )
        .bind(org_id)
        .execute(&mut *c)
        .await?;
        return Ok(0);
    };
    let events = sql::query(
        "SELECT seq, kind, actor FROM audit_events WHERE org_id = $1 AND seq > $2 \
         ORDER BY seq LIMIT $3",
    )
    .bind(org_id)
    .bind(from)
    .bind(BATCH)
    .fetch_all(&mut *c)
    .await?;
    let Some(last) = events.last() else {
        return Ok(0);
    };
    let last_seq: i64 = last.try_get("seq")?;

    let settings = rule_settings(&mut *c).await?;
    let mut seen: BTreeSet<(Rule, String)> = BTreeSet::new();
    for ev in &events {
        let ev_kind: &str = ev.try_get("kind")?;
        let Some(actor) = subject(ev.try_get("actor")?) else {
            continue;
        };
        for s in settings.iter().filter(|s| s.enabled) {
            if s.rule.kinds().iter().any(|k| k.as_str() == ev_kind) {
                seen.insert((s.rule, actor.to_owned()));
            }
        }
    }

    let mut written = 0;
    for (rule, actor) in seen {
        let Some(s) = settings.iter().find(|s| s.rule == rule) else {
            continue;
        };
        let kinds: Vec<&str> = rule.kinds().iter().map(|k| k.as_str()).collect();
        let window = f64::from(s.window_minutes) * 60.0;
        let count: i64 = sql::query_scalar(
            "SELECT count(*) FROM audit_events WHERE org_id = $1 AND kind = ANY($2) AND actor = $3 \
             AND at > now() - make_interval(secs => $4)",
        )
        .bind(org_id)
        .bind(&kinds)
        .bind(&actor)
        .bind(window)
        .fetch_one(&mut *c)
        .await?;
        if count < i64::from(s.threshold) {
            continue;
        }
        // One alert per rule and actor per window: a burst that goes on is one alert.
        let raised: bool = sql::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM audit_events WHERE org_id = $1 AND kind = 'security.alert' \
             AND at > now() - make_interval(secs => $2) \
             AND attrs -> 'rule' ->> 'code' = $3 AND attrs -> 'subject' ->> 'text' = $4)",
        )
        .bind(org_id)
        .bind(window)
        .bind(rule.key())
        .bind(&actor)
        .fetch_one(&mut *c)
        .await?;
        if raised {
            continue;
        }
        if let Some(event) = alert(org_id, s, &actor, count) {
            crate::audit::append(&mut *c, org_id, &event).await?;
            written += 1;
        }
    }
    sql::query("UPDATE notification_cursors SET detect_seq = $2 WHERE org_id = $1")
        .bind(org_id)
        .bind(last_seq)
        .execute(&mut *c)
        .await?;
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_people_and_agents_are_subjects() {
        let id = "0190c0de-0000-7000-8000-000000000001";
        assert!(subject(&format!("agent:{id}")).is_some());
        assert!(subject(&format!("user:{id}")).is_some());
        assert_eq!(subject("service:gateway"), None);
        assert_eq!(subject("agent:nope"), None);
        assert_eq!(subject("user"), None);
    }

    #[test]
    fn an_alert_names_the_rule_count_window_and_subject() {
        let org = Uuid::nil();
        let agent = "0190c0de-0000-7000-8000-000000000001";
        let s = Rule::DeniedBurst.default_settings();
        let e = alert(org, &s, &format!("agent:{agent}"), 12).unwrap();
        assert_eq!(e.kind, kind::SECURITY_ALERT);
        assert_eq!(e.actor, Actor::Service(service::SECURITY));
        assert_eq!(
            e.target,
            Some(Target::Agent(Uuid::parse_str(agent).unwrap()))
        );
        let json = e.attrs.stored().to_json();
        assert_eq!(json["rule"]["code"], "denied_burst");
        assert_eq!(json["count"]["int"], 12);
        assert_eq!(json["threshold"]["int"], 10);
        assert_eq!(json["window_minutes"]["int"], 10);
        assert_eq!(json["subject"]["text"], format!("agent:{agent}"));

        let user = alert(
            org,
            &Rule::SignInFailures.default_settings(),
            &format!("user:{agent}"),
            5,
        )
        .unwrap();
        assert_eq!(user.target, Some(Target::Org(org)));
    }
}
