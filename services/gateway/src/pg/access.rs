//! Who may open a session on a database, and the record of it. Shared by the ways in, the Postgres listener
//! ([`super::listener`]) and the MCP tool `query_database` ([`super::tool`]): both ask the same questions in the same
//! order and leave the same events in the audit log.
//!
//! Logs carry slugs and ids only. Every refusal after the binding is known appends one `db.session.denied` event.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use ls_agent_token::limits::Effect;
use uuid::Uuid;

use super::{PgSession, SessionStats};
use crate::approvals::{HeldAction, Refused, Status};
use crate::audit::{AuditError, CloseReason, EventKind, Outcome, RelayEvent, SessionClose};
use crate::auth::AgentIdentity;
use crate::config::PgBinding;
use crate::credential::{self, Credential, CredentialError, CredentialRequest};
use crate::decrypt::DecryptError;
use crate::egress::{self, EgressError};
use crate::grants::{database_access, key_names};
use crate::relay::Relay;

/// Why an agent does not get a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Denied {
    /// The name is no database this agent's workspace has.
    Unknown,
    NoGrant,
    /// The database's address, or its credential's source, refused.
    NotPermitted,
    GrantsUnavailable,
    /// The address does not resolve, or the password could not be had.
    Unreachable,
    /// The agent's limits hold it for a person's approval.
    Held(Refused),
}

/// A session whose `db.session.opened` is in the audit log.
pub(super) struct Recorded<'a> {
    relay: &'a Relay,
    agent: AgentIdentity,
    secret_id: Uuid,
    version: u32,
    host: String,
    port: u16,
    approval_id: Option<String>,
    expires_at: i64,
    stats: Arc<SessionStats>,
    opened_id: Uuid,
}

impl<'a> Recorded<'a> {
    /// Before any connection to the database. Fail closed: a session the audit log cannot take does not start.
    pub(super) async fn open(relay: &'a Relay, session: &PgSession) -> Result<Self, AuditError> {
        let mut this = Self {
            relay,
            agent: session.agent,
            secret_id: session.binding.secret_id,
            version: session.binding.version,
            host: session.binding.host.clone(),
            port: session.binding.port,
            approval_id: session.approval_id.clone(),
            expires_at: session.expires_at,
            stats: session.stats.clone(),
            opened_id: Uuid::nil(),
        };
        let mut opened = this.event(EventKind::DbOpened, None);
        opened.approval_id = this.approval_id.clone();
        this.opened_id = relay.audit().append(opened).await.inspect_err(|e| {
            tracing::warn!(
                agent_id = %this.agent.agent_id,
                secret_id = %this.secret_id,
                error = %e,
                "pg: db.session.opened not recorded, session refused"
            );
        })?;
        Ok(this)
    }

    fn event(&self, kind: EventKind, attempt_id: Option<Uuid>) -> RelayEvent {
        event(
            kind,
            self.agent,
            (self.secret_id, self.version),
            (&self.host, self.port),
            attempt_id,
        )
    }

    /// Runs `session` until it ends or must end ([`watch`]), then appends `db.session.closed`. `Err` says why it was
    /// stopped: its future was dropped, and its connections with it.
    pub(super) async fn run<T>(
        self,
        interval: Duration,
        session: impl Future<Output = T>,
    ) -> Result<T, CloseReason> {
        let started = tokio::time::Instant::now();
        let approval = self.approval_id.as_deref();
        let done = tokio::select! {
            out = session => Ok(out),
            r = watch(interval, self.relay, self.agent, self.secret_id, approval, self.expires_at) => Err(r),
        };
        let reason = match &done {
            Ok(_) => self.stats.own_reason(),
            Err(stopped) => *stopped,
        };
        let closed = SessionClose {
            reason,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            bytes_in: self.stats.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.stats.bytes_out.load(Ordering::Relaxed),
        };
        tracing::info!(
            agent_id = %self.agent.agent_id,
            secret_id = %self.secret_id,
            reason = reason.as_str(),
            duration_ms = closed.duration_ms,
            "pg: session closed"
        );
        for _ in 0..3 {
            let event = self.event(EventKind::DbClosed(closed), Some(self.opened_id));
            match self.relay.audit().append(event).await {
                Ok(_) | Err(AuditError::Rejected) => return done,
                Err(AuditError::Unavailable) => {}
            }
        }
        tracing::warn!(agent_id = %self.agent.agent_id, "pg: db.session.closed event not recorded");
        done
    }
}

/// A `db.session.*` event. The host is the binding's (configuration).
fn event(
    kind: EventKind,
    agent: AgentIdentity,
    (secret_id, version): (Uuid, u32),
    (host, port): (&str, u16),
    attempt_id: Option<Uuid>,
) -> RelayEvent {
    RelayEvent {
        kind,
        agent_id: agent.agent_id,
        secret_id,
        version,
        method: None,
        host: Some(host.to_owned()),
        port: Some(port),
        status: None,
        attempt_id,
        issued: None,
        session: agent.session,
        internal: false,
        refused_by: None,
        approval_id: None,
    }
}

/// Returns when the session must end: the token or the credential expired, the org's agents were paused or
/// this session revoked (T8), or the grant is gone (or could not be read for three checks in
/// a row). Dropping the relay future closes both legs. Each check also reports the session
/// live for the console.
async fn watch(
    interval: Duration,
    relay: &Relay,
    agent: AgentIdentity,
    secret_id: Uuid,
    approval: Option<&str>,
    expires_at: i64,
) -> CloseReason {
    let agent_id = agent.agent_id;
    let mut failures = 0u8;
    loop {
        relay.auth().keep_alive(&agent, "pg", secret_id.to_string());
        tokio::time::sleep(interval).await;
        let now = time::OffsetDateTime::now_utc();
        if now.unix_timestamp() >= expires_at {
            return CloseReason::Expired;
        }
        match relay.auth().check_access(agent_id, agent.session.jti).await {
            Ok(()) => {}
            // Paused, revoked, blocked, or the state is unreadable: fail closed at once.
            Err(e) => {
                tracing::info!(agent_id = %agent_id, reason = e.as_str(), "pg: session stopped");
                return CloseReason::Revoked;
            }
        }
        match relay
            .grants()
            .grants_on_uncached(agent_id, key_names([secret_id]))
            .await
        {
            Ok(g) => {
                let stands = match database_access(&g, secret_id, now) {
                    Some(Effect::Allow) => Some(true),
                    Some(Effect::Approve) => approved(relay, agent_id, approval).await,
                    Some(Effect::Deny) | None => Some(false),
                };
                match stands {
                    Some(true) => failures = 0,
                    Some(false) => return CloseReason::Revoked,
                    None => failures += 1,
                }
                if failures >= 3 {
                    return CloseReason::Error;
                }
            }
            Err(e) => {
                failures += 1;
                tracing::warn!(
                    reason = e.as_str(),
                    failures,
                    "pg: session grant re-check failed"
                );
                if failures >= 3 {
                    return CloseReason::Error;
                }
            }
        }
    }
}

/// Whether the approval a session stands on still does; `None` when that can't be read. A session opened before the
/// limits held databases has none, and ends.
async fn approved(relay: &Relay, agent_id: Uuid, approval: Option<&str>) -> Option<bool> {
    let Some(id) = approval else {
        return Some(false);
    };
    let status = relay.approvals()?.status(agent_id, id).await?;
    Some(status == Status::Approved)
}

/// What a connection held for a person's approval is asked with. A client opens connections as it needs them, so the
/// approval is for the database and its user, and lasts.
fn held_connection(agent: &AgentIdentity, binding: &PgBinding) -> HeldAction {
    let port = binding.port.to_string();
    let parts = [&binding.host, &port, &binding.database, &binding.user];
    let sha256 = crate::approvals::digest(
        b"locksmith.database.v1",
        parts.map(|p: &String| p.as_bytes()),
    );
    let mut action = serde_json::json!({
        "kind": "database",
        "database": crate::approvals::shown_name(&binding.database),
    });
    if !binding.user.is_empty() {
        action["role"] = crate::approvals::shown_name(&binding.user).into();
    }
    HeldAction {
        agent_id: agent.agent_id,
        session: agent.session,
        secret_id: binding.secret_id,
        rule_sha256: crate::approvals::limit_sha256("databases", Effect::Approve),
        payload_sha256: sha256.clone(),
        target_sha256: Some(sha256),
        preview: serde_json::json!({
            "method": "CONNECT",
            "host": binding.host,
            "path": format!("/{}", crate::approvals::shown_name(&binding.database)),
            "action": action,
        }),
    }
}

/// Binding → relay grant and limits → address guard → a person's approval, when the limits ask → decrypt (design
/// decision 4).
pub(super) async fn check(
    relay: &Relay,
    agent: AgentIdentity,
    token_exp: i64,
    database: &str,
    client_parameters: BTreeMap<String, String>,
) -> Result<PgSession, Denied> {
    let found = find(relay, agent, database).await?;
    let binding = &*found;
    let grants = match relay
        .grants()
        .grants_on(agent.agent_id, key_names([binding.secret_id]))
        .await
    {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(reason = e.as_str(), "pg: agent grants could not be read");
            deny(relay, agent, binding, Outcome::GrantsUnavailable).await;
            return Err(Denied::GrantsUnavailable);
        }
    };
    let now = time::OffsetDateTime::now_utc();
    let access = match database_access(&grants, binding.secret_id, now) {
        Some(a) if a != Effect::Deny => a,
        _ => {
            deny(relay, agent, binding, Outcome::NoGrant).await;
            return Err(Denied::NoGrant);
        }
    };
    drop(grants);
    let addrs = match egress::check_host(
        &binding.host,
        binding.port,
        binding.allow_private_hosts,
        relay.internal_hosts(),
        relay.resolver(),
    )
    .await
    {
        Ok((a, internal)) => {
            if internal {
                tracing::info!(
                    upstream.internal = true,
                    "postgres session to an internal host"
                );
            }
            a
        }
        Err(EgressError::AddressNotAllowed | EgressError::HostNotAllowed) => {
            deny(relay, agent, binding, Outcome::DeniedAddress).await;
            return Err(Denied::NotPermitted);
        }
        Err(EgressError::Unresolvable) => {
            deny(relay, agent, binding, Outcome::UpstreamUnreachable).await;
            return Err(Denied::Unreachable);
        }
    };
    let mut approval_id = None;
    if access == Effect::Approve {
        match crate::approvals::ask(relay, held_connection(&agent, binding)).await {
            Ok((id, mut pass)) => {
                // It lasts, so there is no one-time pass to give back.
                pass.used();
                approval_id = id;
            }
            Err(refused) => {
                deny(relay, agent, binding, Outcome::Denied).await;
                return Err(Denied::Held(refused));
            }
        }
    }
    let request = CredentialRequest {
        agent,
        binding,
        addrs: &addrs,
    };
    let made = credential::credential(relay.credentials(), relay.decryptor(), request).await;
    let Credential {
        user,
        password,
        expires_at,
        hold,
    } = match made {
        Ok(c) => c,
        Err(e) => {
            let (why, answer) = match e {
                CredentialError::Stored(DecryptError::Material(_)) => {
                    (Outcome::MaterialError, Denied::Unreachable)
                }
                CredentialError::Unavailable => {
                    (Outcome::CredentialUnavailable, Denied::Unreachable)
                }
                CredentialError::Stored(DecryptError::Unwrap(_) | DecryptError::Open) => {
                    (Outcome::DecryptFailed, Denied::Unreachable)
                }
                CredentialError::Refused => (Outcome::Denied, Denied::NotPermitted),
            };
            deny(relay, agent, binding, why).await;
            return Err(answer);
        }
    };
    Ok(PgSession {
        agent,
        binding: found.into_owned(),
        addrs,
        client_parameters,
        user,
        password,
        expires_at: expires_at.map_or(token_exp, |end| end.min(token_exp)),
        approval_id,
        hold,
        stats: Arc::default(),
    })
}

/// Log and append one `db.session.denied` event.
async fn deny(relay: &Relay, agent: AgentIdentity, binding: &PgBinding, why: Outcome) {
    tracing::info!(
        agent_id = %agent.agent_id,
        secret_id = %binding.secret_id,
        reason = why.as_str(),
        "pg: session refused"
    );
    let ev = event(
        EventKind::DbDenied(why),
        agent,
        (binding.secret_id, binding.version),
        (&binding.host, binding.port),
        None,
    );
    if let Err(e) = relay.audit().append(ev).await {
        tracing::warn!(error = %e, "pg: db.session.denied event not recorded");
    }
}

/// The binding `database` names: the org's own, else one of its credential source's.
async fn find<'a>(
    relay: &'a Relay,
    agent: AgentIdentity,
    database: &str,
) -> Result<Cow<'a, PgBinding>, Denied> {
    if let Some(binding) = relay.bindings().pg_by_name(database) {
        return Ok(Cow::Borrowed(binding));
    }
    let found = match relay.credentials() {
        Some(source) => source.database(agent, database).await,
        None => Ok(None),
    };
    // No binding, so no secret for the ledger to name: logs only.
    let (reason, answer) = match found {
        Ok(Some(mut binding)) => {
            // Only the install's internal hosts open private addresses to a source's database.
            binding.allow_private_hosts = false;
            return Ok(Cow::Owned(binding));
        }
        Ok(None) => ("unbound", Denied::Unknown),
        Err(CredentialError::Refused) => ("denied", Denied::NotPermitted),
        Err(CredentialError::Stored(_) | CredentialError::Unavailable) => {
            ("lookup_unavailable", Denied::Unreachable)
        }
    };
    tracing::info!(agent_id = %agent.agent_id, reason, "pg: session refused");
    Err(answer)
}
