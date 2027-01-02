//! Appending to the audit ledger from request code (S5 design decisions 1, 2 and 5).
//!
//! Every append runs inside the caller's [`crate::db::Database::with_org`] transaction through
//! `ls_audit::pg::append_in_tx`, so an admin change and its audit event commit or roll back
//! together. Events are built only from `ls_audit`'s allow-listed types ([`Code`], [`Actor`],
//! [`Target`], ids, integers, validated hosts): no string from a request reaches the ledger.

use ls_agent_token::limits::{Effect, GitAccess, Limits, McpAccess};
use ls_audit::pg::{Appended, append_in_tx};
use ls_audit::{Actor, Attrs, Code, Event, Host, Target, Text, attr, kind, outcome};
use time::OffsetDateTime;
use tracing::Instrument;
use uuid::Uuid;

use crate::api_keys::{KeyOwner, Through};
use crate::db::sql::{self, PgConnection};

mod access;
mod agents;
mod api_keys;
mod bindings;
mod certificates;
mod integrations;
mod mcp;
mod members;
mod scans;
mod secrets;
mod sign_in;
mod workloads;
mod workspaces;

pub use access::*;
pub use agents::*;
pub use api_keys::*;
pub use bindings::*;
pub use certificates::*;
pub use integrations::*;
pub use mcp::*;
pub use members::*;
pub use scans::*;
pub use secrets::*;
pub use sign_in::*;
pub use workloads::*;
pub use workspaces::*;

/// The actor of admin requests while the org binding is the dev-only header: it names no user.
/// T1 replaces this with `Actor::User` from the verified session.
pub const DEV_AUTH_ACTOR: Actor = Actor::Service(Code::new("dev_auth"));
/// The actor of a scheduled KMS key rotation, which no person started.
pub const KMS_ROTATION_ACTOR: Actor = Actor::Service(Code::new("kms_rotation"));
/// The actor that places and lifts the workspace hold for the monthly KMS operations limit.
pub const KMS_LIMIT_ACTOR: Actor = Actor::Service(Code::new("kms_limit"));

/// Append `event` to `user`'s own account log (migration 0122, decision WA-2) inside the caller's transaction, which
/// must have the account bound ([`crate::db::Database::with_account`] or [`crate::db::bind_account`]). Holds the
/// account's head row lock until that transaction ends.
pub async fn append_account(
    c: &mut PgConnection,
    user: Uuid,
    event: &Event,
) -> Result<Appended, sql::Error> {
    let span = tracing::info_span!(
        "audit.append_account",
        audit.kind = event.kind.as_str(),
        audit.outcome = event.outcome.as_str(),
    );
    let flow = span.in_scope(|| ls_flows::catalog::AUDIT_APPEND.start());
    match ls_audit::pg::append_account_in_tx(c, user, event)
        .instrument(flow.span().clone())
        .instrument(span)
        .await
    {
        Ok(a) => {
            flow.ok();
            crate::live::note_account_event(user, event.kind);
            Ok(a)
        }
        Err(e) => {
            crate::flows::fail_sql(&flow, &e);
            Err(e)
        }
    }
}

/// Append `event` to `org_id`'s chain inside the caller's transaction (already bound to
/// `org_id`). Holds the org's head row lock until that transaction ends.
pub async fn append(
    c: &mut PgConnection,
    org_id: Uuid,
    event: &Event,
) -> Result<Appended, sql::Error> {
    let span = tracing::info_span!(
        "audit.append",
        org_id = %org_id,
        audit.kind = event.kind.as_str(),
        audit.outcome = event.outcome.as_str(),
        audit.seq = tracing::field::Empty,
    );
    // audit.append (ls-flows): every failed append alerts.
    let flow = span.in_scope(|| ls_flows::catalog::AUDIT_APPEND.start());
    // Done with an API key, or by a service account that signed in: the event says with which key or through which trust.
    let through = crate::api_keys::in_use().map(|through| {
        let mut event = event.clone();
        event.attrs = match through {
            Through::Key(id) => event.attrs.id(attr::VIA_KEY_ID, id),
            Through::Trust(id) => event.attrs.id(attr::VIA_TRUST_ID, id),
        };
        event
    });
    let appended = match append_in_tx(c, org_id, through.as_ref().unwrap_or(event))
        .instrument(flow.span().clone())
        .instrument(span.clone())
        .await
    {
        Ok(a) => {
            flow.ok();
            a
        }
        Err(e) => {
            crate::flows::fail_sql(&flow, &e);
            return Err(e);
        }
    };
    // u64 seq as i64 for OTel (exported as an int); seqs stay far below i64::MAX.
    span.record("audit.seq", i64::try_from(appended.seq).unwrap_or(i64::MAX));
    crate::live::note_event(org_id, event.kind);
    Ok(appended)
}

pub use ls_audit::pg::Once;

/// Idempotent outcome append (`relay.outcome`, or `mcp.upstream_outcome`; shared with the core service: `ls_audit::pg`).
pub async fn append_outcome_once(
    c: &mut PgConnection,
    org_id: Uuid,
    attempt_id: Uuid,
    event: &Event,
) -> Result<Once, sql::Error> {
    ls_audit::pg::append_outcome_once(c, org_id, attempt_id, event).await
}

fn admin(kind: Code, actor: Actor, target: Target, attrs: Attrs) -> Event {
    Event {
        kind,
        actor,
        target: Some(target),
        outcome: outcome::OK,
        attrs,
    }
}

/// A team org event (`org.created`, `org.renamed`, `org.deleted`): the person and the org, and
/// nothing else. An org's name never goes to the ledger.
fn org(kind: Code, user: Uuid, org_id: Uuid) -> Event {
    admin(kind, Actor::User(user), Target::Org(org_id), Attrs::new())
}

/// `member.permission_refused`: `user` asked for a change that needs a permission they do not hold. The permission's key
/// and nothing of the request.
pub fn permission_refused(user: Uuid, org_id: Uuid, permission: crate::authz::Permission) -> Event {
    let attrs = match Code::try_new(permission.key()) {
        Ok(key) => Attrs::new().code(attr::PERMISSION, key),
        // Every key has the shape of a code (tested); one that has not is left out, not the event.
        Err(_) => Attrs::new(),
    };
    Event {
        outcome: outcome::DENIED,
        ..admin(
            kind::MEMBER_PERMISSION_REFUSED,
            Actor::User(user),
            Target::Org(org_id),
            attrs,
        )
    }
}

/// What a diagnostics export held, for its `diagnostics.logs_exported` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogExport {
    /// `ndjson`, `otlp_json` or `csv`.
    pub format: Code,
    /// The time range, Unix seconds.
    pub from: i64,
    pub to: i64,
    pub records: i64,
    pub bytes: i64,
    /// Values the export's second redaction scan changed.
    pub redacted: i64,
}

/// `diagnostics.logs_exported`: `actor` exported operational logs (never a log line, only the size and range).
pub fn diagnostics_logs_exported(actor: Actor, org_id: Uuid, export: LogExport) -> Event {
    admin(
        kind::DIAGNOSTICS_LOGS_EXPORTED,
        actor,
        Target::Org(org_id),
        Attrs::new()
            .code(attr::FORMAT, export.format)
            .int(attr::FROM_TIME, export.from)
            .int(attr::TO_TIME, export.to)
            .int(attr::RECORDS, export.records)
            .int(attr::BYTES, export.bytes)
            .int(attr::REDACTED, export.redacted),
    )
}

/// `diagnostics.logs_viewed`: `actor` read operational logs (never a log line, only how many came back).
pub fn diagnostics_logs_viewed(actor: Actor, org_id: Uuid, records: i64) -> Event {
    admin(
        kind::DIAGNOSTICS_LOGS_VIEWED,
        actor,
        Target::Org(org_id),
        Attrs::new().int(attr::RECORDS, records),
    )
}

/// `notification.rules_changed`: an owner changed the org's notification rules or turned email
/// alerts on or off (N1). Which rules is in the table, not the ledger.
pub fn notification_rules_changed(actor: Actor, org_id: Uuid) -> Event {
    admin(
        kind::NOTIFICATION_RULES_CHANGED,
        actor,
        Target::Org(org_id),
        Attrs::new(),
    )
}

/// `notification.delivery_failed`: an email could not be delivered after its retries (N1
/// decision 7). `reason` is a fixed slug, never provider text.
pub fn notification_delivery_failed(org_id: Uuid, reason: Code) -> Event {
    Event {
        kind: kind::NOTIFICATION_DELIVERY_FAILED,
        actor: Actor::Service(Code::new("control_plane")),
        target: Some(Target::Org(org_id)),
        outcome: outcome::ERROR,
        attrs: Attrs::new()
            .code(attr::CHANNEL, Code::new("email"))
            .code(attr::REASON, reason),
    }
}

/// `policy.changed`: an owner turned a built-in policy on or off (GP-1 to GP-7).
pub fn policy_changed(actor: Actor, org_id: Uuid, policy: Code, enabled: bool) -> Event {
    let state = if enabled {
        Code::new("on")
    } else {
        Code::new("off")
    };
    admin(
        kind::POLICY_CHANGED,
        actor,
        Target::Org(org_id),
        Attrs::new()
            .code(attr::POLICY, policy)
            .code(attr::ENABLED, state),
    )
}

#[cfg(test)]
mod tests;
