//! Live updates: telling open consoles that something changed, so that no page has to ask on a timer.
//!
//! A message names topics ("sessions changed") and nothing else: no id, name, count or value. The page then reads what
//! it shows through the API, with the checks every read has, so a message can leak nothing.
//!
//! Handlers do not publish. A change is noted inside its transaction and sent once that transaction commits
//! ([`crate::db::Database`] does both), so nobody hears of a change that was rolled back, and nobody reads before it is
//! there. [`crate::audit::append`] notes the topics of the event's kind from [`KINDS`]; a change that writes no audit
//! event calls [`note`] or [`note_user`]. A message nobody receives is lost, and that is fine: a console reads again
//! whenever it connects.
//!
//! How a message travels is the [`Publisher`]'s part, and the rest does not know. [`LiveBus`] is the one of a server that
//! runs all the time: a channel in this process, read by `GET /v1/live/stream` ([`crate::api::live`]). A build whose
//! process sleeps between requests gives its own ([`crate::server::Embedded::publisher`]).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ls_audit::{Code, kind as k};
use serde::Serialize;
use tokio::sync::{broadcast, watch};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::db::Database;
use crate::notify::mailer::Mailer;

/// What a console can be told has changed. A console ignores a topic it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Topic {
    /// The user's own notifications.
    Inbox,
    /// A sign-in window the user opened for a connection finished or failed.
    Connect,
    /// An agent session opened, ended or was revoked. Not each call an agent makes.
    Sessions,
    /// A sync is due, started, finished or changed.
    Syncs,
    /// A held call was opened, decided or expired.
    Approvals,
    /// Agents were paused or resumed, or a hold was placed or lifted.
    Holds,
    /// An agent, a member, a grant, a role or a project changed.
    Access,
}

impl Topic {
    pub const ALL: [Self; 7] = [
        Self::Inbox,
        Self::Connect,
        Self::Sessions,
        Self::Syncs,
        Self::Approvals,
        Self::Holds,
        Self::Access,
    ];
}

/// The topics of every audit event kind, each kind once (tested). A new kind goes in one of these rows: the last one
/// when no page shows what it changes.
const KINDS: &[(&[Topic], &[Code])] = &[
    (
        &[Topic::Access],
        &[
            k::AGENT_CREATED,
            k::AGENT_LIMITED,
            k::GRANT_CREATED,
            k::GRANT_REVOKED,
            k::GRANT_LIMITED,
            k::WORKLOAD_IDENTITY_CREATED,
            k::WORKLOAD_IDENTITY_DELETED,
            k::SERVICE_ACCOUNT_CREATED,
            k::SERVICE_ACCOUNT_RENAMED,
            k::SERVICE_ACCOUNT_PAUSED,
            k::SERVICE_ACCOUNT_RESUMED,
            k::SERVICE_ACCOUNT_DELETED,
            k::SERVICE_ACCOUNT_TRUST_ADDED,
            k::SERVICE_ACCOUNT_TRUST_REMOVED,
            k::SERVICE_ACCOUNT_ACCESS_CHANGED,
            k::SERVICE_ACCOUNT_READ_GIVEN,
            k::SERVICE_ACCOUNT_READ_REMOVED,
            k::ORG_RENAMED,
            k::ORG_AGENT_HOOKS_CHANGED,
            k::ORG_DELETED,
            k::ORG_RESTORED,
            k::ORG_ERASED,
            k::MEMBER_INVITED,
            k::INVITE_ACCEPTED,
            k::INVITE_REVOKED,
            k::MEMBER_ROLE_CHANGED,
            k::MEMBER_CUSTOM_ROLE_CHANGED,
            k::GROUP_CREATED,
            k::GROUP_CHANGED,
            k::GROUP_DELETED,
            k::ROLE_CREATED,
            k::ROLE_CHANGED,
            k::ROLE_DELETED,
            k::GROUP_MEMBER_ADDED,
            k::GROUP_MEMBER_REMOVED,
            k::PROJECT_ROLE_SET,
            k::PROJECT_ROLE_REMOVED,
            k::PROJECT_CREATED,
            k::PROJECT_RENAMED,
            k::PROJECT_DELETED,
            k::ENVIRONMENT_CREATED,
            k::ENVIRONMENT_CHANGED,
            k::ENVIRONMENT_DELETED,
            k::PRODUCTION_ACCESS_GIVEN,
            k::PRODUCTION_ACCESS_REMOVED,
            k::ACCESS_GRANT_GIVEN,
            k::ACCESS_GRANT_CHANGED,
            k::ACCESS_GRANT_REMOVED,
            k::RESTRICTION_CHANGED,
        ],
    ),
    (
        &[Topic::Access, Topic::Sessions],
        &[
            k::AGENT_DELETED,
            k::AGENT_BLOCKED,
            k::AGENT_UNBLOCKED,
            k::MEMBER_AGENTS_BLOCKED,
            k::MEMBER_AGENTS_UNBLOCKED,
            k::MEMBER_REMOVED,
            k::MEMBER_LEFT,
            k::AGENT_QUARANTINED,
        ],
    ),
    (&[Topic::Access, Topic::Syncs], &[k::PROJECT_RESTORED]),
    (
        &[Topic::Access, Topic::Approvals],
        &[k::ACCESS_REQUEST_ENDED],
    ),
    (&[Topic::Sessions], &[k::SESSION_REVOKED]),
    (
        &[Topic::Holds],
        &[
            k::AGENTS_PAUSED,
            k::AGENTS_RESUMED,
            k::WORKSPACE_HELD,
            k::WORKSPACE_RELEASED,
        ],
    ),
    (
        &[Topic::Approvals],
        &[
            k::AGENT_APPROVAL_REQUESTED,
            k::AGENT_APPROVAL_DECIDED,
            k::MCP_CALL_HELD,
            k::MCP_CALL_APPROVED,
            k::MCP_CALL_DENIED,
            k::MCP_CALL_EXPIRED,
            k::MCP_REQUEST_OPENED,
            k::MCP_REQUEST_DECIDED,
            k::SECRET_CHANGE_REQUESTED,
            k::SECRET_CHANGE_DECIDED,
            k::SECRET_CHANGE_APPROVAL_GIVEN,
            k::SECRET_CHANGE_BYPASSED,
            k::ACCESS_REQUEST_OPENED,
            k::ACCESS_REQUEST_SENT,
            k::ACCESS_REQUEST_DECIDED,
            k::AGENT_APPROVAL_GIVEN,
        ],
    ),
    (
        &[Topic::Syncs],
        &[
            k::SECRET_CREATED,
            k::SECRET_VERSION_CREATED,
            k::SECRET_DELETED,
            k::SECRET_RENAMED,
            k::SECRET_SYNCED,
            k::INTEGRATION_CONNECTION_CREATED,
            k::INTEGRATION_CONNECTION_CHANGED,
            k::INTEGRATION_CONNECTION_DELETED,
            k::INTEGRATION_CONNECTION_SHARED,
            k::INTEGRATION_CONNECTION_UNSHARED,
            k::INTEGRATION_SYNC_CREATED,
            k::INTEGRATION_SYNC_CHANGED,
            k::INTEGRATION_SYNC_DELETED,
            k::INTEGRATION_SYNC_RAN,
            k::INTEGRATION_SYNC_IMPORTED,
            k::INTEGRATION_SYNC_FAILING,
            k::KUBERNETES_CLUSTER_ADDED,
            k::KUBERNETES_CLUSTER_REMOVED,
            k::KUBERNETES_DELIVERED,
            k::SCAN_SOURCE_ADDED,
            k::SCAN_SOURCE_REMOVED,
            k::SCAN_FINDING_DECIDED,
            k::SCAN_SETTINGS_CHANGED,
            k::SCAN_STORED_SECRET_FOUND,
        ],
    ),
    (
        &[],
        &[
            k::RELAY_ATTEMPT,
            k::RELAY_OUTCOME,
            k::RELAY_DENIED,
            k::GIT_FETCH,
            k::GIT_PUSH,
            k::GIT_DENIED,
            k::AWS_CREDENTIALS_ISSUED,
            k::AWS_CREDENTIALS_DENIED,
            k::GCP_CREDENTIALS_ISSUED,
            k::GCP_CREDENTIALS_DENIED,
            k::SSH_LOGIN_SIGNED,
            k::SSH_LOGIN_DENIED,
            k::DB_SESSION_DENIED,
            k::DB_SESSION_OPENED,
            k::DB_SESSION_CLOSED,
            k::AGENT_ROTATED,
            k::WORKLOAD_IDENTITY_EXCHANGED,
            k::WORKLOAD_IDENTITY_DENIED,
            k::SERVICE_ACCOUNT_SIGNED_IN,
            k::SERVICE_ACCOUNT_SIGN_IN_REFUSED,
            k::SERVICE_ACCOUNT_READ_REFUSED,
            k::SECRET_READ,
            k::SECRET_EXPORTED,
            k::WORKSPACE_EXPORT_REQUESTED,
            k::WORKSPACE_EXPORT_APPROVED,
            k::WORKSPACE_EXPORT_DENIED,
            k::AUTH_SIGN_IN,
            k::AUTH_SIGN_OUT,
            k::AUTH_VERIFY_FAILED,
            k::AUTH_EMAIL_CODE_SENT,
            k::AUTH_EMAIL_CODE_PASSED,
            k::AUTH_EMAIL_CODE_FAILED,
            k::AUTH_EMAIL_CODE_SWITCHED,
            k::AUTH_AUTHENTICATOR_ADDED,
            k::AUTH_AUTHENTICATOR_REMOVED,
            k::AUTH_AUTHENTICATOR_PASSED,
            k::AUTH_AUTHENTICATOR_FAILED,
            k::AUTH_RECOVERY_CODE_USED,
            k::AUTH_DEVICE_ADDED,
            k::AUTH_DEVICE_SIGNED_OUT,
            k::AUTH_SIGN_IN_PASS_GIVEN,
            k::AUTH_PASSWORD_RESET_LINK_MADE,
            k::AUTH_PASSWORD_RESET_EMAILED,
            k::AUTH_PASSWORD_RESET_DONE,
            k::AUTH_IDENTITY_LINKED,
            k::ACCOUNT_DELETION_REQUESTED,
            k::ACCOUNT_DELETION_CANCELLED,
            k::ACCOUNT_SUSPENDED,
            k::ACCOUNT_REINSTATED,
            k::ORG_CREATED,
            k::ORG_SIGN_IN_RULES_CHANGED,
            k::ORG_SIGN_IN_RULES_RESET,
            k::MCP_CALL,
            k::MCP_UPSTREAM_CALL,
            k::MCP_UPSTREAM_OUTCOME,
            k::MCP_INPUT_REQUIRED,
            k::MCP_INPUT_ANSWERED,
            k::MCP_SKILL_LOAD,
            k::MCP_SKILL_FILE_READ,
            k::CREDENTIAL_ISSUED,
            k::MCP_ISSUER_REVOKE,
            k::AGENT_REFUSED,
            k::NOTIFICATION_RULES_CHANGED,
            k::NOTIFICATION_DELIVERY_FAILED,
            k::MEMBER_PERMISSION_REFUSED,
            k::PROJECT_RESTORE_PREVIEWED,
            k::BINDING_CREATED,
            k::BINDING_UPDATED,
            k::BINDING_DELETED,
            k::BINDING_PINNED,
            k::BINDING_TESTED,
            k::POLICY_CHANGED,
            k::SHARE_CREATED,
            k::SHARE_OPENED,
            k::SHARE_REVOKED,
            k::GITHUB_APP_SETUP,
            k::DECOY_CREATED,
            k::HONEY_TRIGGERED,
            k::SECURITY_ALERT,
            k::SECURITY_RULES_CHANGED,
            k::SECURITY_HOOK_ADDED,
            k::SECURITY_HOOK_REMOVED,
            k::KMS_KEY_CREATED,
            k::KMS_KEY_CHANGED,
            k::KMS_KEY_ROTATED,
            k::KMS_KEY_DELETION_SCHEDULED,
            k::KMS_KEY_DELETION_CANCELLED,
            k::KMS_DEFAULTS_CHANGED,
            k::KMS_GRANT_GIVEN,
            k::KMS_GRANT_CHANGED,
            k::KMS_GRANT_REMOVED,
            k::KMS_USED,
            k::MCP_SERVER_ADDED,
            k::MCP_CONNECTION_AUTHORIZED,
            k::MCP_CONNECTION_CHANGED,
            k::MCP_CONNECTION_REMOVED,
            k::MCP_CONNECTION_TOKEN_REUSED,
            k::MCP_LIMITS_CHANGED,
            k::MCP_SERVER_CHANGED,
            k::MCP_SERVER_REMOVED,
            k::MCP_ACCOUNT_CONNECTED,
            k::MCP_ACCOUNT_REMOVED,
            k::MCP_SERVER_CHECKED,
            k::MCP_SERVER_NEEDS_ATTENTION,
            k::MCP_SERVER_RECONNECTED,
            k::MCP_TOOL_REVIEWED,
            k::MCP_RULE_ADDED,
            k::MCP_RULE_REMOVED,
            k::MCP_STEWARD_CHANGED,
            k::AGENT_SIGN_IN_ENDING,
            k::ORG_AGENT_SIGN_IN_CHANGED,
            k::ORG_AGENT_IDLE_CHANGED,
            k::ORG_CREDENTIAL_DAYS_CHANGED,
            k::CERTIFICATE_AUTHORITY_CREATED,
            k::CERTIFICATE_AUTHORITY_ACTIVATED,
            k::CERTIFICATE_AUTHORITY_DISABLED,
            k::CERTIFICATE_ISSUED,
            k::CERTIFICATE_REVOKED,
            k::CERTIFICATE_EXPIRING,
            k::AUDIT_STREAM_ADDED,
            k::AUDIT_STREAM_CHANGED,
            k::AUDIT_STREAM_REMOVED,
            k::AUDIT_STREAM_SENT,
            k::AUDIT_STREAM_FAILING,
            k::AUDIT_STREAM_PAUSED,
            k::AUDIT_STREAM_RECOVERED,
            k::NOTIFICATION_CHANNEL_ADDED,
            k::NOTIFICATION_CHANNEL_CHANGED,
            k::NOTIFICATION_CHANNEL_REMOVED,
            k::NOTIFICATION_CHANNEL_TESTED,
            k::NOTIFICATION_CHANNEL_FAILING,
            k::NOTIFICATION_CHANNEL_PAUSED,
            k::NOTIFICATION_CHANNEL_RECOVERED,
            k::DYNAMIC_SECRET_CREATED,
            k::DYNAMIC_SECRET_CHANGED,
            k::DYNAMIC_SECRET_DELETED,
            k::LEASE_STARTED,
            k::LEASE_ENDED,
            k::LEASE_CLEANUP_FAILED,
            k::ROTATION_CREATED,
            k::ROTATION_CHANGED,
            k::ROTATION_DELETED,
            k::ROTATION_SUCCEEDED,
            k::ROTATION_FAILED,
            k::ROTATION_OLD_VALUE_ENDED,
            k::ROTATION_OLD_VALUE_KEPT,
            k::ROTATION_DUE,
            k::DIAGNOSTICS_LOGS_EXPORTED,
            k::DIAGNOSTICS_LOGS_VIEWED,
            k::API_KEY_CREATED,
            k::API_KEY_REPLACED,
            k::API_KEY_REVOKED,
            k::API_KEY_REPORTED,
            k::API_KEY_SETTINGS_CHANGED,
            k::API_KEY_SHORTENED,
            k::API_KEY_ENDING,
        ],
    ),
];

/// Kinds after which someone may no longer belong to the workspace: every open stream of it checks its user again.
const LEAVES: &[Code] = &[k::MEMBER_REMOVED, k::MEMBER_LEFT, k::ORG_DELETED];

/// Kinds after which a sync may have to run: they mark syncs stale, or change whether one runs by itself.
const SYNC_WORK: &[Code] = &[
    k::SECRET_CREATED,
    k::SECRET_VERSION_CREATED,
    k::SECRET_DELETED,
    k::INTEGRATION_CONNECTION_CHANGED,
    k::INTEGRATION_SYNC_CREATED,
    k::INTEGRATION_SYNC_CHANGED,
    k::PROJECT_RESTORED,
];

/// The topics of an event kind; empty for one no page follows.
fn topics_of(kind: Code) -> &'static [Topic] {
    KINDS
        .iter()
        .find(|(_, kinds)| kinds.contains(&kind))
        .map_or(&[], |(topics, _)| topics)
}

/// What one transaction changed, for one workspace and either everyone in it or one user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub org_id: Uuid,
    /// The one user it concerns; `None` for the whole workspace.
    pub user: Option<Uuid>,
    pub topics: BTreeSet<Topic>,
    /// Someone may have left the workspace.
    pub left: bool,
    /// An event people are notified of was written: the notification pass has work ([`crate::work::Job::Notify`]).
    pub notify: bool,
    /// A sync may have become due: the automatic runs have work ([`crate::work::Job::Syncs`]).
    pub syncs: bool,
    /// The kinds of audit event it wrote that the publisher follows ([`Publisher::follows`]). A call's outcome
    /// ([`crate::audit::append_outcome_once`]) is not among them: only the attempt is noted.
    pub events: BTreeSet<Code>,
}

impl Change {
    /// Whether anyone has to hear of it.
    fn says_something(&self) -> bool {
        self.left || self.notify || self.syncs || !self.topics.is_empty() || !self.events.is_empty()
    }
}

/// What one transaction wrote to one user's own account log, which belongs to no workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountChange {
    pub user: Uuid,
    /// The kinds of event it wrote.
    pub events: BTreeSet<Code>,
}

/// The changes noted in the running transaction.
#[derive(Debug, Default)]
pub(crate) struct Noted {
    changes: BTreeMap<(Uuid, Option<Uuid>), Change>,
    accounts: BTreeMap<Uuid, BTreeSet<Code>>,
}

tokio::task_local! {
    static NOTED: RefCell<Noted>;
}

/// Runs a transaction's body and answers with what it noted. A transaction opened inside it notes for itself.
pub(crate) async fn noting<T>(body: impl Future<Output = T>) -> (T, Noted) {
    NOTED
        .scope(RefCell::default(), async {
            let value = body.await;
            (value, NOTED.with(RefCell::take))
        })
        .await
}

/// Adds to the running transaction's notes. Outside one, or on a server with no live updates, nothing listens.
fn add(org_id: Uuid, user: Option<Uuid>, f: impl FnOnce(&mut Change)) {
    let _ = NOTED.try_with(|noted| {
        f(noted
            .borrow_mut()
            .changes
            .entry((org_id, user))
            .or_insert_with(|| Change {
                org_id,
                user,
                topics: BTreeSet::new(),
                left: false,
                notify: false,
                syncs: false,
                events: BTreeSet::new(),
            }));
    });
}

/// Notes that `topic` changed for everyone in the workspace, for a change that writes no audit event.
pub fn note(org_id: Uuid, topic: Topic) {
    add(org_id, None, |c| {
        c.topics.insert(topic);
    });
}

/// Notes that `topic` changed for one user of the workspace.
pub fn note_user(org_id: Uuid, user: Uuid, topic: Topic) {
    add(org_id, Some(user), |c| {
        c.topics.insert(topic);
    });
}

/// Notes that a sync may have become due, for a change that writes no audit event.
pub fn note_syncs_due(org_id: Uuid) {
    add(org_id, None, |c| {
        c.topics.insert(Topic::Syncs);
        c.syncs = true;
    });
}

/// Notes what an audit event of `kind` changes ([`crate::audit::append`] calls it for every event).
pub(crate) fn note_event(org_id: Uuid, kind: Code) {
    add(org_id, None, |c| {
        c.topics.extend(topics_of(kind));
        c.left |= LEAVES.contains(&kind);
        c.notify |= crate::notify::Kind::parse(kind.as_str()).is_some();
        c.syncs |= SYNC_WORK.contains(&kind);
        c.events.insert(kind);
    });
}

/// Notes an event of `kind` in `user`'s own account log ([`crate::audit::append_account`] calls it for every event).
pub(crate) fn note_account_event(user: Uuid, kind: Code) {
    let _ = NOTED.try_with(|noted| {
        noted
            .borrow_mut()
            .accounts
            .entry(user)
            .or_default()
            .insert(kind);
    });
}

/// How a console connects to hear of changes, as `live_updates` of `GET /v1/me` says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum LiveUpdates {
    /// Server-sent events from `GET /v1/live/stream`.
    Stream,
    /// The hosting build's own connection, opened with a ticket its API gives.
    Ticket,
}

/// The longest a request waits for its changes to be sent.
pub const PUBLISH_LIMIT: Duration = Duration::from_secs(2);

pub type Publishing<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// Carries committed changes to whoever has to know.
pub trait Publisher: Send + Sync {
    /// Sends the changes of one committed transaction. The request waits for it, because a process that sleeps between
    /// requests may do nothing after its answer. It gets [`PUBLISH_LIMIT`], and a failure is its own to log.
    fn publish(&self, changes: Vec<Change>) -> Publishing<'_>;

    /// Whether this build starts work of its own when an event of `kind` is written. A transaction that wrote only
    /// events nobody follows is not published at all, so an agent's allowed call does not wait for the publisher.
    fn follows(&self, _kind: Code) -> bool {
        false
    }

    /// Hears what the transaction wrote to users' own account logs, under the same limit. No console follows those, so
    /// a build with no work of its own there leaves it out.
    fn publish_accounts(&self, _: Vec<AccountChange>) -> Publishing<'_> {
        Box::pin(std::future::ready(()))
    }

    /// How consoles hear of them; `None` when they do not.
    fn offers(&self) -> Option<LiveUpdates>;
}

/// The server's way to send changes.
#[derive(Clone)]
pub enum Live {
    Bus(LiveBus),
    Embedded(Arc<dyn Publisher>),
}

impl Live {
    pub(crate) async fn publish(&self, noted: Noted) {
        match self {
            Self::Bus(bus) => bus.publish(noted),
            Self::Embedded(p) => {
                let followed = |mut events: BTreeSet<Code>| {
                    events.retain(|k| p.follows(*k));
                    events
                };
                let changes: Vec<_> = noted
                    .changes
                    .into_values()
                    .map(|c| Change {
                        events: followed(c.events),
                        ..c
                    })
                    .filter(|c| c.says_something())
                    .collect();
                let accounts: Vec<_> = noted
                    .accounts
                    .into_iter()
                    .map(|(user, events)| AccountChange {
                        user,
                        events: followed(events),
                    })
                    .filter(|a| !a.events.is_empty())
                    .collect();
                let sent = async {
                    if !changes.is_empty() {
                        p.publish(changes).await;
                    }
                    if !accounts.is_empty() {
                        p.publish_accounts(accounts).await;
                    }
                };
                if tokio::time::timeout(PUBLISH_LIMIT, sent).await.is_err() {
                    tracing::warn!("changes were not published in time");
                }
            }
        }
    }

    /// How consoles hear of changes here; `None` when they do not.
    pub fn offers(&self) -> Option<LiveUpdates> {
        match self {
            Self::Bus(_) => Some(LiveUpdates::Stream),
            Self::Embedded(p) => p.offers(),
        }
    }
}

/// Changes a slow reader may fall behind before it is told to read everything again.
const BACKLOG: usize = 1024;
/// Streams one user may hold open at once: each visible tab has one.
const STREAMS_PER_USER: usize = 20;

/// Carries committed changes to the streams open in this process. For a server that runs all the time as one process;
/// clones share it.
#[derive(Clone)]
pub struct LiveBus(Arc<Bus>);

struct Bus {
    changes: broadcast::Sender<Change>,
    closed: watch::Sender<bool>,
    open: Mutex<HashMap<Uuid, usize>>,
}

impl Default for LiveBus {
    fn default() -> Self {
        Self(Arc::new(Bus {
            changes: broadcast::Sender::new(BACKLOG),
            closed: watch::Sender::new(false),
            open: Mutex::default(),
        }))
    }
}

impl LiveBus {
    /// Sends what a committed transaction noted. Nobody listening is no failure. A change that only names its events is
    /// left out: nothing here acts on one, and it would use up the readers' backlog.
    pub(crate) fn publish(&self, noted: Noted) {
        for change in noted.changes.into_values() {
            if change.topics.is_empty() && !change.left && !change.notify && !change.syncs {
                continue;
            }
            let _ = self.0.changes.send(change);
        }
    }

    /// Every change from now on.
    pub fn subscribe(&self) -> broadcast::Receiver<Change> {
        self.0.changes.subscribe()
    }

    /// Ends every stream, now and later: a server that is stopping would otherwise wait for every open tab.
    pub fn close(&self) {
        self.0.closed.send_replace(true);
    }

    /// Resolves once [`Self::close`] was called.
    pub(crate) async fn closed(&self) {
        // The sender lives in `self`, so waiting cannot fail.
        let _ = self.0.closed.subscribe().wait_for(|closed| *closed).await;
    }

    /// A place for one more stream of `user`, held until it is dropped; `None` when they have too many.
    pub(crate) fn admit(&self, user: Uuid) -> Option<Place> {
        let mut open = self.0.open.lock().unwrap_or_else(PoisonError::into_inner);
        let n = open.entry(user).or_default();
        if *n >= STREAMS_PER_USER {
            return None;
        }
        *n += 1;
        Some(Place {
            bus: self.clone(),
            user,
        })
    }
}

/// One open stream's place (see [`LiveBus::admit`]).
pub(crate) struct Place {
    bus: LiveBus,
    user: Uuid,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut open = self
            .bus
            .0
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = open.get_mut(&self.user) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.user);
            }
        }
    }
}

/// How long changes gather before a notification pass, so a burst of events is one pass.
const GATHER: Duration = Duration::from_millis(500);

/// Runs the notification pass of a workspace as soon as something in it is worth telling, so an inbox does not wait
/// for the pass every minute. That one stays: it covers what this one misses (a backlog it fell behind on, a pass that
/// failed, what ends by time alone).
pub async fn notify_on_change(
    db: Database,
    bus: LiveBus,
    mailer: Option<Arc<dyn Mailer>>,
    console_url: Option<String>,
) {
    let mut changes = bus.subscribe();
    loop {
        let mut orgs = BTreeSet::new();
        match changes.recv().await {
            Ok(change) if change.notify => orgs.insert(change.org_id),
            Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => return,
        };
        tokio::time::sleep(GATHER).await;
        while let Ok(change) = changes.try_recv() {
            if change.notify {
                orgs.insert(change.org_id);
            }
        }
        for org_id in orgs {
            crate::notify::catch_up(&db, org_id, mailer.as_ref(), console_url.as_deref()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_event_kind_says_which_topics_it_changes_once() {
        for kind in k::ALL {
            let rows = KINDS
                .iter()
                .flat_map(|(_, kinds)| *kinds)
                .filter(|c| *c == kind)
                .count();
            assert_eq!(
                rows,
                1,
                "{} must be in exactly one row of live::KINDS",
                kind.as_str()
            );
        }
    }

    #[tokio::test]
    async fn notes_are_gathered_per_transaction_and_an_inner_one_keeps_its_own() {
        let (org, user) = (Uuid::now_v7(), Uuid::now_v7());
        let (inner, outer) = noting(async {
            note_event(org, k::MEMBER_REMOVED);
            note(org, Topic::Syncs);
            note_event(org, k::RELAY_ATTEMPT);
            noting(async { note_user(org, user, Topic::Inbox) }).await.1
        })
        .await;
        let outer: Vec<_> = outer.changes.into_values().collect();
        assert_eq!(outer.len(), 1);
        assert!(outer[0].left);
        assert_eq!(
            outer[0].topics,
            [Topic::Access, Topic::Sessions, Topic::Syncs].into()
        );
        assert_eq!(
            outer[0].events,
            [k::MEMBER_REMOVED, k::RELAY_ATTEMPT].into()
        );
        let inner: Vec<_> = inner.changes.into_values().collect();
        assert_eq!(inner[0].user, Some(user));
        assert_eq!(inner[0].topics, [Topic::Inbox].into());
    }

    #[tokio::test]
    async fn a_change_that_only_names_its_events_reaches_no_stream() {
        let (bus, org) = (LiveBus::default(), Uuid::now_v7());
        let mut changes = bus.subscribe();
        for kind in [k::AUTH_VERIFY_FAILED, k::MEMBER_REMOVED] {
            bus.publish(noting(async { note_event(org, kind) }).await.1);
        }
        assert_eq!(
            changes.try_recv().unwrap().events,
            [k::MEMBER_REMOVED].into()
        );
        assert!(changes.try_recv().is_err());
    }

    #[derive(Default)]
    struct Heard(std::sync::Mutex<Vec<Change>>);

    impl Publisher for Heard {
        fn publish(&self, changes: Vec<Change>) -> Publishing<'_> {
            self.0.lock().unwrap().extend(changes);
            Box::pin(std::future::ready(()))
        }

        fn follows(&self, kind: Code) -> bool {
            kind == k::HONEY_TRIGGERED
        }

        fn offers(&self) -> Option<LiveUpdates> {
            None
        }
    }

    #[tokio::test]
    async fn an_event_nobody_follows_is_not_published() {
        let heard = Arc::new(Heard::default());
        let live = Live::Embedded(heard.clone());
        let org = Uuid::now_v7();
        for kind in [k::RELAY_ATTEMPT, k::MCP_CALL] {
            let ((), noted) = noting(async { note_event(org, kind) }).await;
            live.publish(noted).await;
        }
        assert!(heard.0.lock().unwrap().is_empty());

        let ((), noted) = noting(async {
            note_event(org, k::RELAY_ATTEMPT);
            note_event(org, k::HONEY_TRIGGERED);
        })
        .await;
        live.publish(noted).await;
        let told = heard.0.lock().unwrap();
        assert_eq!(told.len(), 1);
        assert_eq!(told[0].events, [k::HONEY_TRIGGERED].into());
    }

    #[test]
    fn a_user_has_a_limited_number_of_streams_and_a_closed_one_frees_its_place() {
        let (bus, user) = (LiveBus::default(), Uuid::now_v7());
        let mut places: Vec<_> = (0..STREAMS_PER_USER)
            .map(|_| bus.admit(user).unwrap())
            .collect();
        assert!(bus.admit(user).is_none());
        assert!(bus.admit(Uuid::now_v7()).is_some());
        places.pop();
        assert!(bus.admit(user).is_some());
    }
}
