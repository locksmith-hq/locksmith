//! The ledger line of one relayed call.

use super::*;

/// `host` or `host:port` when the URL names a non-default port (span attribute only).
pub(super) fn span_host(url: &Url) -> String {
    let host = url.host_str().unwrap_or("-");
    match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    }
}

/// What every event of one call shares. The host is recorded only when the outcome says the
/// origin matched the binding ([`Outcome::origin_checked`]).
pub(super) struct CallAudit {
    pub(super) agent_id: Uuid,
    pub(super) session: crate::session::Session,
    pub(super) secret_id: Uuid,
    pub(super) version: u32,
    pub(super) method: Option<Method>,
    pub(super) host: Option<String>,
    pub(super) port: Option<u16>,
    /// Set once the target passed the address guard as one of the install's internal hosts.
    pub(super) internal: std::sync::atomic::AtomicBool,
    /// Set once a person's approval let the call through.
    pub(super) approval: std::sync::OnceLock<String>,
}

impl CallAudit {
    pub(super) fn event(
        &self,
        kind: EventKind,
        status: Option<u16>,
        attempt_id: Option<Uuid>,
    ) -> RelayEvent {
        let host_ok = match kind {
            EventKind::Attempt => true,
            EventKind::Outcome(o) | EventKind::Denied(o) => o.origin_checked(),
            EventKind::GitFetch(_)
            | EventKind::GitPush(_)
            | EventKind::GitDenied(_)
            | EventKind::SshSigned
            | EventKind::SshDenied(_)
            | EventKind::DbDenied(_)
            | EventKind::DbOpened
            | EventKind::DbClosed(_) => true,
            EventKind::CredentialIssued => false,
        };
        RelayEvent {
            kind,
            agent_id: self.agent_id,
            secret_id: self.secret_id,
            version: self.version,
            method: self.method,
            host: self.host.clone().filter(|_| host_ok),
            port: self.port.filter(|_| host_ok),
            status,
            attempt_id,
            issued: None,
            session: self.session,
            internal: host_ok && self.internal.load(std::sync::atomic::Ordering::Relaxed),
            refused_by: None,
            approval_id: self
                .approval
                .get()
                .cloned()
                .filter(|_| matches!(kind, EventKind::Attempt | EventKind::Outcome(_))),
        }
    }
}

/// Append the outcome of an attempt, retrying failures that may be transient. The control
/// plane returns the stored event for a resent outcome, so a retry after a lost response does
/// not append twice. Git delegation records its outcomes through this too.
pub(crate) async fn append_outcome(relay: &Relay, ev: RelayEvent) -> bool {
    let mut wait = relay.options.outcome_retry_backoff;
    for try_no in 0..=relay.options.outcome_retries {
        match relay.audit.append(ev.clone()).await {
            Ok(_) => return true,
            Err(crate::audit::AuditError::Rejected) => {
                tracing::error!(kind = ?ev.kind, "outcome event refused by the ledger");
                return false;
            }
            Err(crate::audit::AuditError::Unavailable) => {
                tracing::warn!(kind = ?ev.kind, attempt = try_no + 1, "outcome event not appended");
                if try_no < relay.options.outcome_retries {
                    tokio::time::sleep(wait).await;
                    wait = wait.saturating_mul(2);
                }
            }
        }
    }
    false
}
