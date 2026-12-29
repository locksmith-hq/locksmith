//! A person says yes to one action of an agent (agent data model v2, slice V6).
//!
//! A limits rule (V5) whose effect is `approve` holds a matching relay call. An agent's client gives up long before a
//! person answers, so the gateway refuses the call at once and asks here what to do
//! (`POST /internal/v1/gateway/relay-approvals`):
//!
//! * `pass`: a person approved this exact call (once: the pass is used up here), or calls to its method, host and path
//!   that the same rule holds (for a while; never a `DELETE`). The gateway lets the call through.
//! * `waiting`: an approval is open for a person to decide. The first held call opens it, and the same call again
//!   while it is open names it.
//! * `denied`: a person denied this call in the last hour.
//! * `busy`: the agent has too many approvals open already.
//!
//! The people who may decide are the people who may change the agent's limits: workspace owners and admins, and the
//! agent's own people (whoever can take a limit off can let one call through). Where an owner or admin set a limit
//! that asks first, the agent's own people may only refuse ([`Standing::may_approve`]): nobody approves past a control that
//! somebody else put on them. Approving a `DELETE` in production takes a fresh two-factor code from a user who has
//! two-factor authentication on ([`fresh_code`]). A user's agent asks its person, and owners and admins too when the
//! limit is theirs; an agent identity's ask goes to owners and admins. Where users or groups were chosen for an
//! environment's calls (a private build, migration 0191), they approve instead of the agent's own people, who may still
//! refuse ([`Standing`]). The agent may ask how its own approval stands
//! ([`relay_approval_status`]). The call itself is known by its hash; the person deciding sees its
//! method, host and path and what its query, headers and body say, with anything named or shaped like a credential
//! already cut out by the gateway. Query, headers and body are kept only while the approval is open ([`Kept`]): once it
//! is decided or expires the database drops them (migration 0141), and they never go to the audit log, a notification
//! or a log line.

use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::access_requests::{self, AccessRequestState as Asked};
use super::agent_reach::{admin_scope_limit_applies, environment_limit_applies};
use super::agent_sessions::{Said, session_of};
use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{InternalWriteErrors, ListErrors, WriteErrors};
use super::{Page, PageParams, Paged};
use crate::agent_rights::{self, AgentPeople};
use crate::app::AppState;
use crate::audit;
use crate::auth::{HumanSession, OrgBinding, ServiceOrgBinding};
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, Row};
use crate::problem::ApiError;
use crate::{authenticator, second_step};

/// Most approvals one agent may have open at once.
pub const MAX_OPEN_PER_AGENT: i64 = 20;
/// How long a held call waits for a person before the approval closes.
pub const OPEN_HOURS: i32 = 24;
/// How long a denial answers the same call again without a new approval.
pub const DENIED_MINUTES: i32 = 60;
/// The longest pass (minutes) for a connection that needs more than one approval.
const SHARED_PASS_MINUTES: i32 = 60;
/// How long an approval of one call can be used.
pub const CALL_PASS_MINUTES: i32 = 60;
/// How long an approval for a while lasts, at least and at most.
pub const RULE_PASS_MINUTES: std::ops::RangeInclusive<i32> = 15..=24 * 60;
/// Longest host or path kept in a preview.
const MAX_PREVIEW_PART: usize = 512;
/// Longest text of a body kept in a preview, in bytes.
const MAX_BODY_TEXT: usize = 4096;

/// Longest text of a query kept in a preview, in bytes.
const MAX_QUERY_TEXT: usize = 2048;
/// Longest header names and values kept in a preview together, in bytes.
const MAX_HEADERS_TEXT: usize = 4096;
/// Most headers kept in a preview.
const MAX_HEADERS: usize = 64;

fn is_false(b: &bool) -> bool {
    !*b
}

/// What the query of a held relay call says, as the gateway shows it.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CallQuery {
    /// A `name=value` line for each parameter, decoded, with anything named or shaped like a credential cut out
    /// (`[REDACTED]`).
    #[schema(max_length = 2048)]
    pub text: String,
    /// The text is only the start of the query.
    pub truncated: bool,
    /// Something was cut out of the text.
    pub redacted: bool,
}

/// One header an agent sends with a held relay call.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CallHeader {
    /// Lower case.
    pub name: String,
    /// The value, or `[REDACTED]` where it is named or shaped like a credential.
    pub text: String,
    /// The value is only its start.
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}

/// That there is one: what a query says goes to the person deciding and nowhere else.
impl std::fmt::Debug for CallQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallQuery").finish_non_exhaustive()
    }
}

/// The name only, for the same reason.
impl std::fmt::Debug for CallHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallHeader")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// What the body of a held relay call says, as the gateway shows it.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CallBody {
    /// The body as text, with anything named or shaped like a credential cut out (`[REDACTED]`); absent when the body
    /// is not text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(max_length = 4096)]
    pub text: Option<String>,
    /// The whole body's size in bytes.
    pub bytes: u64,
    /// The text is only the start of the body.
    pub truncated: bool,
    /// Something was cut out of the text.
    pub redacted: bool,
}

/// The size only: what a body says goes to the person deciding and nowhere else.
impl std::fmt::Debug for CallBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallBody")
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

/// Most updates of one push kept in a preview.
const MAX_UPDATES: usize = 20;
/// Most push options, or things a cloud role may do, kept in a preview.
const MAX_LINES: usize = 20;
/// Longest name (a branch, a database, a role) kept in a preview, in bytes.
const MAX_NAME: usize = 255;

/// What an approval is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    /// One HTTP call.
    Http,
    /// The updates of one push.
    GitPush,
    /// A connection to a database.
    Database,
    /// Short-lived cloud credentials.
    CloudCredentials,
    /// Logins to an SSH server.
    Ssh,
}

impl ApprovalKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::GitPush => "git_push",
            Self::Database => "database",
            Self::CloudCredentials => "cloud_credentials",
            Self::Ssh => "ssh",
        }
    }

    fn parse(s: &str) -> Result<Self, sql::Error> {
        Ok(match s {
            "http" => Self::Http,
            "git_push" => Self::GitPush,
            "database" => Self::Database,
            "cloud_credentials" => Self::CloudCredentials,
            "ssh" => Self::Ssh,
            _ => return Err(sql::Error::Protocol("unknown approval kind".into())),
        })
    }
}

/// What a push does to a branch or tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GitChange {
    Create,
    /// It adds commits; the ones there stay.
    Update,
    /// It may drop commits: the push does not show that the new commit follows the old one.
    Force,
    Delete,
}

/// One branch or tag a push changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GitUpdate {
    /// `refs/heads/main`.
    #[serde(rename = "ref")]
    #[schema(max_length = 255)]
    pub name: String,
    /// The commit it is at; absent for a new one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old: Option<String>,
    /// The commit it moves to; absent when it is removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new: Option<String>,
    pub change: GitChange,
}

/// What a held action that is not an HTTP call does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HeldAction {
    GitPush {
        /// The ones that remove something first.
        #[schema(max_items = 20)]
        updates: Vec<GitUpdate>,
        /// How many more branches and tags it changes.
        #[serde(default)]
        more: u32,
        /// What the push asks the Git server besides (`git push -o`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[schema(max_items = 20)]
        options: Vec<String>,
    },
    Database {
        #[schema(max_length = 255)]
        database: String,
        /// The database user the agent connects as; absent when one is made for the session.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<String>,
    },
    CloudCredentials {
        /// `aws`.
        #[schema(max_length = 16)]
        provider: String,
        #[schema(max_length = 512)]
        role: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        region: Option<String>,
        duration_secs: u32,
        /// What the credentials may do, a line each; empty: all that the role may.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[schema(max_items = 20)]
        allows: Vec<String>,
    },
    Ssh {
        /// The user on the server.
        #[schema(max_length = 64)]
        user: String,
        port: u16,
    },
}

impl HeldAction {
    fn kind(&self) -> ApprovalKind {
        match self {
            Self::GitPush { .. } => ApprovalKind::GitPush,
            Self::Database { .. } => ApprovalKind::Database,
            Self::CloudCredentials { .. } => ApprovalKind::CloudCredentials,
            Self::Ssh { .. } => ApprovalKind::Ssh,
        }
    }

    fn check(&self) -> Result<(), ApiError> {
        let text = |s: &str, max: usize| {
            !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
        };
        let commit = |c: &Option<String>| {
            c.as_deref().is_none_or(|c| {
                matches!(c.len(), 40 | 64)
                    && c.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
        };
        let lines = |l: &[String]| l.len() <= MAX_LINES && l.iter().all(|s| text(s, MAX_NAME));
        let ok = match self {
            Self::GitPush {
                updates, options, ..
            } => {
                !updates.is_empty()
                    && updates.len() <= MAX_UPDATES
                    && updates
                        .iter()
                        .all(|u| text(&u.name, MAX_NAME) && commit(&u.old) && commit(&u.new))
                    && lines(options)
            }
            Self::Database { database, role } => {
                text(database, MAX_NAME) && role.as_deref().is_none_or(|r| text(r, MAX_NAME))
            }
            Self::CloudCredentials {
                provider,
                role,
                region,
                allows,
                ..
            } => {
                text(provider, 16)
                    && text(role, MAX_PREVIEW_PART)
                    && region.as_deref().is_none_or(|r| text(r, 64))
                    && lines(allows)
            }
            Self::Ssh { user, .. } => text(user, 64),
        };
        if ok {
            Ok(())
        } else {
            Err(ApiError::validation("invalid `preview.action`"))
        }
    }

    /// Whether it removes something, or may.
    fn deletes(&self) -> bool {
        match self {
            Self::GitPush { updates, .. } => updates
                .iter()
                .any(|u| matches!(u.change, GitChange::Force | GitChange::Delete)),
            _ => false,
        }
    }
}

/// How a person may approve something, and whether a user with two-factor authentication enters a fresh code for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Terms {
    /// This one action, once.
    once: bool,
    /// The same again for a while.
    for_a_while: bool,
    code: bool,
}

impl Terms {
    /// `has_target`: the gateway said what an approval for a while would cover. `production`: the key is of a
    /// production environment.
    fn of(preview: &CallPreview, has_target: bool, production: bool) -> Self {
        let deletes =
            deletes(&preview.method) || preview.action.as_ref().is_some_and(HeldAction::deletes);
        let kind = preview.kind();
        Self {
            // A client opens connections as it needs them, so one connection is not a unit a person can approve.
            once: !matches!(kind, ApprovalKind::Database | ApprovalKind::Ssh),
            for_a_while: has_target
                && match kind {
                    ApprovalKind::Http => !deletes,
                    ApprovalKind::GitPush => false,
                    ApprovalKind::Database | ApprovalKind::Ssh => true,
                    ApprovalKind::CloudCredentials => !production,
                },
            code: production && (deletes || kind == ApprovalKind::CloudCredentials),
        }
    }
}

/// What the person deciding sees of a held relay call.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CallPreview {
    /// Upper case. `PUSH`, `CONNECT` and `ASSUME` for a push, a database or SSH server, and cloud credentials.
    #[schema(max_length = 16)]
    pub method: String,
    #[schema(max_length = 512)]
    pub host: String,
    /// The path only, with anything shaped like a credential cut out.
    #[schema(max_length = 512)]
    pub path: String,
    /// What is done, when it is not an HTTP call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<HeldAction>,
    /// The host or path is only its start.
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    /// What the query says; absent when the call has none and once the approval is no longer open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<CallQuery>,
    /// The headers the agent sends, by name; an approval of the call covers them. Those that only say who is calling
    /// or how to answer (`User-Agent`, `Accept`, `Accept-Language`, `Idempotency-Key`, `X-Request-Id`, `Traceparent`,
    /// `Tracestate`) are not covered and not listed. Empty once the approval is no longer open.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(max_items = 64)]
    pub headers: Vec<CallHeader>,
    /// The call has more headers than are listed.
    #[serde(default, skip_serializing_if = "is_false")]
    pub headers_truncated: bool,
    /// What the body says; absent when the call has none, once the approval is no longer open, and from a gateway
    /// that does not send it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<CallBody>,
}

impl CallPreview {
    fn kind(&self) -> ApprovalKind {
        self.action
            .as_ref()
            .map_or(ApprovalKind::Http, HeldAction::kind)
    }

    fn check(&self) -> Result<(), ApiError> {
        if let Some(action) = &self.action {
            action.check()?;
        }
        let ok = !self.method.is_empty()
            && self.method.len() <= 16
            && self.method.bytes().all(|b| b.is_ascii_uppercase())
            && !self.host.is_empty()
            && self.host.len() <= MAX_PREVIEW_PART
            && self.path.starts_with('/')
            && self.path.len() <= MAX_PREVIEW_PART
            && !self.path.contains('?')
            && [&self.host, &self.path]
                .iter()
                .all(|s| !s.chars().any(char::is_control));
        if !ok {
            return Err(ApiError::validation(
                "`preview` is an upper-case method, a host and a path (no query), each at most 512 characters",
            ));
        }
        let text_ok = |t: &str, max: usize| {
            t.len() <= max
                && !t
                    .chars()
                    .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        };
        if self
            .query
            .as_ref()
            .is_some_and(|q| !text_ok(&q.text, MAX_QUERY_TEXT))
        {
            return Err(ApiError::validation(
                "`preview.query.text` is text of at most 2048 bytes",
            ));
        }
        let headers_len: usize = self
            .headers
            .iter()
            .map(|h| h.name.len() + h.text.len())
            .sum();
        if self.headers.len() > MAX_HEADERS
            || headers_len > MAX_HEADERS_TEXT
            || !self.headers.iter().all(|h| {
                !h.name.is_empty()
                    && text_ok(&h.name, MAX_HEADERS_TEXT)
                    && text_ok(&h.text, MAX_HEADERS_TEXT)
            })
        {
            return Err(ApiError::validation(
                "`preview.headers` is at most 64 headers, 4096 bytes together",
            ));
        }
        match self.body.as_ref().and_then(|b| b.text.as_ref()) {
            Some(t) if !text_ok(t, MAX_BODY_TEXT) => Err(ApiError::validation(
                "`preview.body.text` is text of at most 4096 bytes",
            )),
            _ => Ok(()),
        }
    }
}

/// The parts of a preview the `request_body` column holds while the approval is open.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    query: Option<CallQuery>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    headers: Vec<CallHeader>,
    #[serde(default, skip_serializing_if = "is_false")]
    headers_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    body: Option<CallBody>,
}

impl Kept {
    /// Takes them out of `preview`; `None` when it has none.
    fn take_from(preview: &mut CallPreview) -> Option<Self> {
        let kept = Self {
            query: preview.query.take(),
            headers: std::mem::take(&mut preview.headers),
            headers_truncated: std::mem::take(&mut preview.headers_truncated),
            body: preview.body.take(),
        };
        (kept.query.is_some()
            || !kept.headers.is_empty()
            || kept.headers_truncated
            || kept.body.is_some())
        .then_some(kept)
    }

    /// Reads the column. Before the query and headers were kept it held the body alone.
    fn read(column: &str) -> Self {
        serde_json::from_str(column).unwrap_or_else(|_| Self {
            body: serde_json::from_str(column).ok(),
            ..Self::default()
        })
    }
}

/// A relay call a limits rule holds for a person's yes. Never the call itself: its hash, and a preview.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HeldRelay {
    pub agent_id: Uuid,
    /// The verified token's `jti`, to name the session; absent for a short-lived credential.
    #[serde(default)]
    pub token_jti: Option<Uuid>,
    /// The agent's own id of the conversation, when the call said it.
    #[serde(default)]
    #[schema(max_length = 200)]
    pub conversation: Option<String>,
    /// The agent's id of the call, when the call said that alone.
    #[serde(default)]
    #[schema(max_length = 200)]
    pub call_id: Option<String>,
    pub secret_id: Uuid,
    /// SHA-256 of the holding rule as the gateway read it (its JSON), lowercase hex.
    pub rule_sha256: String,
    /// SHA-256 of the call: method, URL, the headers an approval covers and body. Lowercase hex.
    pub payload_sha256: String,
    /// SHA-256 of the call's method, origin and path, lowercase hex: what an approval for a while covers. Without it the
    /// call can be approved once only.
    #[serde(default)]
    pub target_sha256: Option<String>,
    /// The agent's idempotency key; the payload's hash and the key's id when it sent none, so the same call made
    /// with another key is another approval.
    #[serde(default)]
    #[schema(max_length = 128)]
    pub operation_id: Option<String>,
    pub preview: CallPreview,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HeldRelayOutcome {
    Pass,
    Waiting,
    Denied,
    Busy,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct HeldRelayAnswer {
    pub outcome: HeldRelayOutcome,
    /// The approval a person decides (`apv_...`), for `waiting` and `denied`; for `pass`, the one that lets the call
    /// through, for the audit log. A pass of this exact call was set aside: the gateway gives it back if the call
    /// fails before it is sent.
    #[schema(required = true)]
    pub approval_id: Option<String>,
}

fn answer(outcome: HeldRelayOutcome, approval_id: Option<String>) -> Json<HeldRelayAnswer> {
    Json(HeldRelayAnswer {
        outcome,
        approval_id,
    })
}

fn sha_ok(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn operation_ok(s: &str) -> bool {
    (1..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
}

#[utoipa::path(
    post,
    path = "/internal/v1/gateway/relay-approvals",
    operation_id = "hold_relay_call",
    tag = "internal",
    summary = "Ask what to do with a relay call that waits for a person (gateway only)",
    description = "A limits rule with `approve` matched the call. `pass` when a person approved this exact call (the pass is set aside, and given back with `release` if the call fails before it is sent) or, for a while, calls to its method, host and path that the same rule holds, `waiting` with the approval to decide (the first held call opens it; the people who decide are told), `denied` when a person denied this call in the last hour, `busy` when the agent has 20 approvals open. Hashes and a preview only: the query, headers and body come with their credentials cut out, and are kept until the approval is decided.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
    ),
    request_body = HeldRelay,
    responses(
        (status = 200, description = "OK", body = HeldRelayAnswer),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn held_relay(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<HeldRelay>,
) -> Result<Json<HeldRelayAnswer>, ApiError> {
    if !sha_ok(&input.rule_sha256)
        || !sha_ok(&input.payload_sha256)
        || !input.target_sha256.as_deref().is_none_or(sha_ok)
    {
        return Err(ApiError::validation(
            "`rule_sha256`, `payload_sha256` and `target_sha256` must be lowercase hex SHA-256",
        ));
    }
    input.preview.check()?;
    let operation = input
        .operation_id
        .clone()
        .unwrap_or_else(|| format!("{}:{}", input.payload_sha256, input.secret_id));
    if !operation_ok(&operation) {
        return Err(ApiError::validation(
            "`operation_id` is 1 to 128 visible characters",
        ));
    }
    let org_id = org.org_id;
    let invalid = |_| ApiError::validation("invalid `preview`");
    let mut preview = input.preview.clone();
    // What the call says goes to its own column, which the database empties when the approval is decided.
    let kept = Kept::take_from(&mut preview)
        .map(|k| serde_json::to_string(&k))
        .transpose()
        .map_err(invalid)?;
    let preview = serde_json::to_string(&preview).map_err(invalid)?;
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let agent = input.agent_id;
                // A pass a person gave: for this exact call first (it is used up), else for calls like it.
                let pass: Option<(Uuid, String, String)> = sql::query_as(
                    "SELECT id, approve_scope, public_id FROM agent_approvals \
                     WHERE state = 'approved' AND agent_id = $1 AND secret_id = $2 AND pass_until > now() \
                       AND ((approve_scope = 'call' AND payload_sha256 = $3 AND spent_at IS NULL) \
                            OR (approve_scope = 'rule' AND rule_sha256 = $4 AND target_sha256 = $5)) \
                     ORDER BY approve_scope = 'call' DESC, pass_until DESC LIMIT 1 \
                     FOR UPDATE",
                )
                .bind(agent)
                .bind(input.secret_id)
                .bind(&input.payload_sha256)
                .bind(&input.rule_sha256)
                .bind(&input.target_sha256)
                .fetch_optional(&mut *c)
                .await?;
                if let Some((id, scope, public_id)) = pass {
                    if scope == "call" {
                        sql::query("UPDATE agent_approvals SET spent_at = now() WHERE id = $1")
                            .bind(id)
                            .execute(&mut *c)
                            .await?;
                    }
                    return Ok(answer(HeldRelayOutcome::Pass, Some(public_id)));
                }
                // An ask nobody answered in time ends, so the next call asks again.
                expire_due(&mut *c, org_id).await?;
                let open: Option<String> = sql::query_scalar(
                    "SELECT public_id FROM agent_approvals \
                     WHERE state = 'open' AND agent_id = $1 AND operation_id = $2 AND secret_id = $3",
                )
                .bind(agent)
                .bind(&operation)
                .bind(input.secret_id)
                .fetch_optional(&mut *c)
                .await?;
                if let Some(id) = open {
                    return Ok(answer(HeldRelayOutcome::Waiting, Some(id)));
                }
                let denied: Option<String> = sql::query_scalar(
                    "SELECT public_id FROM agent_approvals \
                     WHERE state = 'denied' AND agent_id = $1 AND payload_sha256 = $2 AND secret_id = $4 \
                       AND decided_at > now() - make_interval(mins => $3) \
                     ORDER BY decided_at DESC LIMIT 1",
                )
                .bind(agent)
                .bind(&input.payload_sha256)
                .bind(DENIED_MINUTES)
                .bind(input.secret_id)
                .fetch_optional(&mut *c)
                .await?;
                if let Some(id) = denied {
                    return Ok(answer(HeldRelayOutcome::Denied, Some(id)));
                }
                let open_count: i64 = sql::query_scalar(
                    "SELECT count(*) FROM agent_approvals WHERE state = 'open' AND agent_id = $1",
                )
                .bind(agent)
                .fetch_one(&mut *c)
                .await?;
                if open_count >= MAX_OPEN_PER_AGENT {
                    return Ok(answer(HeldRelayOutcome::Busy, None));
                }
                let said = Said::of(input.token_jti, &input.conversation, &input.call_id);
                let session = session_of(c, org_id, agent, said).await?;
                // Two gateways holding the same call at once: the unique open key keeps one approval. An agent or
                // key of another org (or none) inserts nothing.
                let created: Option<(Uuid, String)> = sql::query_as(
                    "INSERT INTO agent_approvals (org_id, agent_id, session_id, requested_by, secret_id, \
                       operation_id, payload_sha256, rule_sha256, preview, expires_at, request_body, \
                       target_sha256, kind) \
                     SELECT $1, a.id, \
                       $3, a.owner_user_id, k.id, $5, $6, $7, $8::jsonb, now() + make_interval(hours => $9), $10::jsonb, $11, $12 \
                     FROM agents a JOIN secrets k ON k.org_id = a.org_id AND k.id = $4 \
                     WHERE a.id = $2 \
                     ON CONFLICT (org_id, agent_id, operation_id) WHERE state = 'open' DO NOTHING \
                     RETURNING id, public_id",
                )
                .bind(org_id)
                .bind(agent)
                .bind(session.map(|(id, _)| id))
                .bind(input.secret_id)
                .bind(&operation)
                .bind(&input.payload_sha256)
                .bind(&input.rule_sha256)
                .bind(&preview)
                .bind(OPEN_HOURS)
                .bind(&kept)
                .bind(&input.target_sha256)
                .bind(input.preview.kind().as_str())
                .fetch_optional(&mut *c)
                .await?;
                let id = match created {
                    Some((id, public_id)) => {
                        let event =
                            audit::agent_approval_requested(agent, id, Some(input.secret_id));
                        audit::append(c, org_id, &event).await?;
                        Some(public_id)
                    }
                    None => sql::query_scalar(
                        "SELECT public_id FROM agent_approvals \
                         WHERE state = 'open' AND agent_id = $1 AND operation_id = $2 AND secret_id = $3",
                    )
                    .bind(agent)
                    .bind(&operation)
                    .bind(input.secret_id)
                    .fetch_optional(&mut *c)
                    .await?,
                };
                match id {
                    Some(id) => Ok::<_, ApiError>(answer(HeldRelayOutcome::Waiting, Some(id))),
                    None => Err(ApiError::not_found()),
                }
            })
        })
        .await
}

/// A one-call pass the gateway set aside and didn't use.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReleasePass {
    pub agent_id: Uuid,
    /// The approval `pass` named (`apv_...`).
    pub approval_id: String,
}

#[utoipa::path(
    post,
    path = "/internal/v1/gateway/relay-approvals/release",
    operation_id = "release_relay_pass",
    tag = "internal",
    summary = "Give back a one-call pass the call didn't use (gateway only)",
    description = "The held call failed before the gateway sent it (its binding or origin refused it, or the key couldn't be decrypted): the approval of that exact call lets it through once more, until the pass ends. Nothing for an approval of a rule, an unknown approval or a pass that has ended. `204` either way.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
    ),
    request_body = ReleasePass,
    responses(
        (status = 204, description = "Given back, or nothing to give back"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn release_relay_pass(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<ReleasePass>,
) -> Result<axum::http::StatusCode, ApiError> {
    state
        .db()
        .with_org(org.org_id, move |c| {
            Box::pin(async move {
                sql::query(
                    "UPDATE agent_approvals SET spent_at = NULL \
                     WHERE public_id = $1 AND agent_id = $2 AND state = 'approved' \
                       AND approve_scope = 'call' AND spent_at IS NOT NULL AND pass_until > now()",
                )
                .bind(&input.approval_id)
                .bind(input.agent_id)
                .execute(&mut *c)
                .await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// An agent's question about its own approval.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RelayApprovalQuestion {
    pub agent_id: Uuid,
    /// The approval `waiting` or `denied` named (`apv_...`), or the agent's request for access (`acr_...`).
    pub approval_id: String,
}

/// How an approval stands for the agent that asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RelayApprovalState {
    /// Nobody has decided yet.
    Waiting,
    /// The same call goes through now, or the access works.
    Approved,
    Denied,
    /// It lets nothing through: nobody answered in time, or its pass was used or has ended.
    Expired,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RelayApprovalStatus {
    pub state: RelayApprovalState,
    /// The slug of the MCP server that an approved request for access opened, while the access lasts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_server: Option<String>,
}

#[utoipa::path(
    post,
    path = "/internal/v1/gateway/relay-approvals/status",
    operation_id = "read_relay_approval",
    tag = "internal",
    summary = "How an agent's approval stands (gateway only)",
    description = "For the agent that asked: `404` for another agent's approval, as for one that does not exist. Says nothing of who decided or why.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
    ),
    request_body = RelayApprovalQuestion,
    responses(
        (status = 200, description = "OK", body = RelayApprovalStatus),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn relay_approval_status(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<RelayApprovalQuestion>,
) -> Result<Json<RelayApprovalStatus>, ApiError> {
    if input.approval_id.starts_with("acr_") {
        let stands = state
            .db()
            .with_org(org.org_id, move |c| {
                Box::pin(async move {
                    access_requests::stands(c, input.agent_id, &input.approval_id)
                        .await
                        .map_err(ApiError::from)
                })
            })
            .await?;
        let (asked, server) = stands.ok_or_else(ApiError::not_found)?;
        let state = match asked {
            Asked::Draft | Asked::Open => RelayApprovalState::Waiting,
            Asked::Active => RelayApprovalState::Approved,
            Asked::Denied => RelayApprovalState::Denied,
            Asked::Ended | Asked::Withdrawn | Asked::Expired => RelayApprovalState::Expired,
        };
        return Ok(Json(RelayApprovalStatus {
            state,
            mcp_server: server.filter(|_| asked == Asked::Active),
        }));
    }
    let found: Option<(String, bool)> = state
        .db()
        .with_org(org.org_id, move |c| {
            Box::pin(async move {
                sql::query_as(
                    "SELECT state, CASE WHEN state = 'open' THEN expires_at > now() \
                       ELSE coalesce(pass_until > now(), false) \
                         AND (approve_scope = 'rule' OR spent_at IS NULL) END \
                     FROM agent_approvals WHERE public_id = $1 AND agent_id = $2",
                )
                .bind(&input.approval_id)
                .bind(input.agent_id)
                .fetch_optional(&mut *c)
                .await
                .map_err(ApiError::from)
            })
        })
        .await?;
    let (stored, live) = found.ok_or_else(ApiError::not_found)?;
    let state = match (ApprovalState::parse(&stored)?, live) {
        (ApprovalState::Open, true) => RelayApprovalState::Waiting,
        (ApprovalState::Approved, true) => RelayApprovalState::Approved,
        (ApprovalState::Denied, _) => RelayApprovalState::Denied,
        _ => RelayApprovalState::Expired,
    };
    Ok(Json(RelayApprovalStatus {
        state,
        mcp_server: None,
    }))
}

/// Ends the bound org's approvals nobody answered in time, each with `agent.approval_decided` (`expired`), so the
/// person who asked is told. Run before each fan-out pass, before a held call looks for an open approval and before a
/// list.
pub(crate) async fn expire_due(c: &mut PgConnection, _org_id: Uuid) -> Result<u64, sql::Error> {
    let due: Vec<(Uuid, Uuid, Uuid)> = sql::query_as(
        "UPDATE agent_approvals SET state = 'expired', decided_at = now() \
          WHERE state = 'open' AND expires_at <= now() \
          RETURNING id, agent_id, org_id",
    )
    .fetch_all(&mut *c)
    .await?;
    for (id, agent, org) in &due {
        let event = audit::agent_approval_decided(
            ls_audit::Actor::Service(ls_audit::service::CONTROL_PLANE),
            *agent,
            *id,
            "expired",
        );
        audit::append(&mut *c, *org, &event).await?;
    }
    Ok(due.len() as u64)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    Open,
    Approved,
    Denied,
    Expired,
}

impl ApprovalState {
    fn parse(s: &str) -> Result<Self, sql::Error> {
        Ok(match s {
            "open" => Self::Open,
            "approved" => Self::Approved,
            "denied" => Self::Denied,
            "expired" => Self::Expired,
            other => {
                return Err(sql::Error::Decode(
                    format!("unknown approval state {other}").into(),
                ));
            }
        })
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
        }
    }
}

/// What an approval lets through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApproveScope {
    /// That exact call, once, within an hour.
    Call,
    /// Any call to the same method, host and path that the same rule holds, until `pass_until`.
    Rule,
}

/// One action of an agent that waits, or waited, for a person's yes.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentApproval {
    pub id: Uuid,
    pub agent_id: Uuid,
    pub agent_name: String,
    /// The connection the call came from, when known.
    pub session_id: Option<Uuid>,
    /// The person of a user's agent, who is told the answer; none for an agent identity.
    pub requested_by: Option<Uuid>,
    /// The key the call would use.
    pub secret_id: Option<Uuid>,
    pub secret_name: Option<String>,
    pub kind: ApprovalKind,
    pub preview: CallPreview,
    pub state: ApprovalState,
    pub approve_scope: Option<ApproveScope>,
    pub decided_by: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub decided_at: Option<OffsetDateTime>,
    pub decision_note: String,
    /// Whether you may let this call through. The agent's own users may not where an owner or admin set a limit that
    /// asks first; they may still refuse.
    pub can_approve: bool,
    /// Users or groups were chosen to approve agents' calls in an environment whose key it uses: they do, or an owner or
    /// admin, and not the agent's own users.
    pub chosen_approvers: bool,
    /// How many users have to approve it before the call goes through.
    pub approvals_needed: i32,
    /// How many of them have.
    pub approvals_given: i32,
    /// Whether it can be approved for this once (`call`). A connection to a database or an SSH server is approved for a while instead.
    pub can_approve_once: bool,
    /// Whether it can be approved for a while (`rule`). A `DELETE` is approved one call at a time, and so are a push,
    /// cloud credentials for production and a call whose gateway did not say what it acts on.
    pub can_approve_for_a_while: bool,
    /// An approval lets calls through until then; one call is used once (`spent_at`).
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub pass_until: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub spent_at: Option<OffsetDateTime>,
    /// An open approval closes unanswered then.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
}

/// A SQL condition: the limits document `$limits` asks a person first for what the approval `p` is about.
macro_rules! asks {
    ($limits:literal) => {
        concat!(
            "coalesce(CASE p.kind WHEN 'git_push' THEN ",
            $limits,
            " ->> 'git' LIKE 'approve%' WHEN 'database' THEN ",
            $limits,
            " ->> 'databases' = 'approve' WHEN 'ssh' THEN ",
            $limits,
            " ->> 'databases' = 'approve' WHEN 'cloud_credentials' THEN ",
            $limits,
            " ->> 'cloud' = 'approve' ELSE ",
            $limits,
            r#" @> '{"rules": [{"effect": "approve"}]}' END, false)"#
        )
    };
}

/// The keys `used.id` that the call of an approval `p` may use, for a `FROM`: the one it names, and the others of a
/// binding that has it, because a binding can combine keys of several environments and the gateway checks the limits
/// of each.
macro_rules! used_keys {
    () => {
        "(SELECT p.secret_id AS id UNION SELECT x.id FROM gateway_binding_defs b \
           JOIN secrets x ON x.org_id = b.org_id AND strpos(lower(b.spec::text), x.id::text) > 0 \
           WHERE b.org_id = p.org_id AND strpos(lower(b.spec::text), p.secret_id::text) > 0) used"
    };
}

/// A SQL condition on an approval `p` and its agent `a`: an owner or admin set a limit that asks first, on the agent, on
/// the environment of a key it uses or on a grant whose limits the gateway checks for one. Any such limit for this kind
/// of access counts, not only the one that held the call: an agent's own people could otherwise put a wider limit of
/// their own in front of it and approve that.
macro_rules! asked_by_admin {
    () => {
        concat!(
            "((a.limits_by_admin AND ",
            asks!("a.limits"),
            ") OR EXISTS (SELECT 1 FROM ",
            used_keys!(),
            " JOIN secrets s ON s.org_id = p.org_id AND s.id = used.id
               JOIN agent_grants g ON g.org_id = s.org_id
               JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id
               WHERE g.agent_id = p.agent_id AND g.limits_by_admin AND ",
            asks!("g.limits"),
            " AND ((g.secret_id = s.id AND g.mode = CASE p.kind WHEN 'cloud_credentials' THEN 'delegate' ELSE 'relay' END AND (g.expires_at IS NULL OR g.expires_at > now()))
                   OR ",
            admin_scope_limit_applies!(),
            ")) OR EXISTS (SELECT 1 FROM ",
            used_keys!(),
            " JOIN secrets s ON s.org_id = p.org_id AND s.id = used.id
               JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id WHERE ",
            environment_limit_applies!(),
            " AND ",
            asks!("e.agent_limits"),
            "))"
        )
    };
}

/// Whether an owner or admin set a limit that asks first for what this approval is about. Runs in the workspace's
/// transaction.
pub(crate) async fn is_asked_by_admin(
    c: &mut PgConnection,
    org_id: Uuid,
    approval_id: Uuid,
) -> Result<bool, sql::Error> {
    let asked: Option<bool> = sql::query_scalar(concat!(
        "SELECT ",
        asked_by_admin!(),
        " FROM agent_approvals p JOIN agents a ON a.org_id = p.org_id AND a.id = p.agent_id \
         WHERE p.org_id = $1 AND p.id = $2"
    ))
    .bind(org_id)
    .bind(approval_id)
    .fetch_optional(c)
    .await?;
    Ok(asked.unwrap_or(false))
}

/// A SQL condition on an approval `p`: approvers were chosen for the environment of a key it uses.
macro_rules! routed {
    () => {
        concat!(
            "EXISTS (SELECT 1 FROM ",
            used_keys!(),
            " JOIN secrets s ON s.org_id = p.org_id AND s.id = used.id WHERE agent_calls_routed(s.environment_id))"
        )
    };
}

/// A SQL condition on an approval `p`: every key it uses is of an environment in the array `$mine`
/// ([`approver_environments`]). A binding can combine keys of several, and being chosen for one says nothing of another.
macro_rules! chosen {
    ($mine:literal) => {
        concat!(
            "(cardinality(",
            $mine,
            "::uuid[]) > 0 AND EXISTS (SELECT 1 FROM secrets s WHERE s.org_id = p.org_id AND s.id = p.secret_id \
               AND s.environment_id = ANY(",
            $mine,
            ")) AND NOT EXISTS (SELECT 1 FROM ",
            used_keys!(),
            " JOIN secrets s ON s.org_id = p.org_id AND s.id = used.id WHERE s.environment_id <> ALL(",
            $mine,
            ")))"
        )
    };
}

/// The environments whose agents' calls the caller was chosen to approve.
async fn approver_environments(
    c: &mut PgConnection,
    org: &OrgBinding,
) -> Result<Vec<Uuid>, sql::Error> {
    let Some(me) = org.user else {
        return Ok(Vec::new());
    };
    sql::query_scalar(
        "SELECT e.id FROM environments e WHERE agent_calls_routed(e.id) \
           AND EXISTS (SELECT 1 FROM agent_call_approvers(e.id) d WHERE d = $1)",
    )
    .bind(me)
    .fetch_all(c)
    .await
}

/// The users chosen to approve what this approval is about, or `None` where nobody was chosen: those chosen for every
/// environment whose key it uses. Runs in the workspace's transaction.
pub(crate) async fn chosen_approvers(
    c: &mut PgConnection,
    org_id: Uuid,
    approval_id: Uuid,
) -> Result<Option<Vec<Uuid>>, sql::Error> {
    let routed: Option<bool> = sql::query_scalar(concat!(
        "SELECT ",
        routed!(),
        " FROM agent_approvals p WHERE p.org_id = $1 AND p.id = $2"
    ))
    .bind(org_id)
    .bind(approval_id)
    .fetch_optional(&mut *c)
    .await?;
    if routed != Some(true) {
        return Ok(None);
    }
    let users = sql::query_scalar(concat!(
        "WITH places AS (SELECT DISTINCT s.environment_id AS id FROM agent_approvals p, LATERAL ",
        used_keys!(),
        " JOIN secrets s ON s.id = used.id WHERE p.org_id = $1 AND p.id = $2 AND s.org_id = p.org_id) \
         SELECT d FROM places CROSS JOIN LATERAL agent_call_approvers(places.id) AS d \
         GROUP BY d HAVING count(*) = (SELECT count(*) FROM places)"
    ))
    .bind(org_id)
    .bind(approval_id)
    .fetch_all(c)
    .await?;
    Ok(Some(users))
}

/// What decides who may let a held call through, besides who the caller is.
#[derive(Debug, Clone, Copy)]
struct Standing {
    /// An owner or admin set a limit that asks first.
    asked_by_admin: bool,
    /// Approvers were chosen for it.
    routed: bool,
    /// The caller is one of them, for every key it uses.
    chosen: bool,
    /// The approval policy, if there is one, takes the caller's approval now.
    by_policy: bool,
}

impl Standing {
    fn of_row(r: &sql::PgRow) -> Result<Self, sql::Error> {
        Ok(Self {
            asked_by_admin: r.try_get("asked_by_admin")?,
            routed: r.try_get("routed")?,
            chosen: r.try_get("chosen")?,
            by_policy: r.try_get("by_policy")?,
        })
    }

    /// As it is now, for the caller.
    async fn read(
        c: &mut PgConnection,
        org: &OrgBinding,
        approval_id: Uuid,
    ) -> Result<Self, sql::Error> {
        let mine = approver_environments(&mut *c, org).await?;
        let row = sql::query(concat!(
            "SELECT ",
            asked_by_admin!(),
            " AS asked_by_admin, ",
            routed!(),
            " AS routed, ",
            chosen!("$2"),
            " AS chosen, agent_call_may_approve(p.id, $3) AS by_policy FROM agent_approvals p JOIN agents a ON a.org_id = p.org_id AND a.id = p.agent_id WHERE p.id = $1"
        ))
        .bind(approval_id)
        .bind(&mine)
        .bind(org.user)
        .fetch_one(c)
        .await?;
        Self::of_row(&row)
    }

    /// Whether the caller may let a held call of this agent through: whoever may change every limit; the agent's own
    /// people while no owner or admin asked for the approval and nobody was chosen for it; for other agents, a user
    /// chosen for it or, where nobody was, a member with `agents.approve`, who may still refuse it otherwise. And in
    /// every case only while the approval policy takes their approval.
    fn may_approve(self, org: &OrgBinding, people: &AgentPeople) -> bool {
        self.by_policy && self.stands(org, people)
    }

    fn stands(self, org: &OrgBinding, people: &AgentPeople) -> bool {
        org.has(Permission::AgentsOthers)
            || if agent_rights::owns(org, people) {
                !self.asked_by_admin && !self.routed
            } else {
                self.chosen || (!self.routed && org.has(Permission::AgentsApprove))
            }
    }
}

/// Ends what was let through with an environment's keys by a user who may not approve there now that its approvers were
/// chosen anew: the agent's own people, and those no longer chosen. What an owner or admin approved stays. The caller has
/// the environment locked, which waits for a decision under way.
pub async fn end_passes_after_choosing(
    c: &mut PgConnection,
    environment_id: Uuid,
) -> Result<(), ApiError> {
    sql::query(concat!(
        "UPDATE agent_approvals p SET pass_until = now() FROM agents a, environments e \
         WHERE e.id = $1 AND p.org_id = e.org_id AND a.org_id = p.org_id AND a.id = p.agent_id \
           AND p.state = 'approved' AND p.pass_until > now() \
           AND NOT EXISTS (SELECT 1 FROM memberships m WHERE m.org_id = p.org_id AND m.user_id = p.decided_by \
                             AND m.role IN ('owner', 'admin')) \
           AND (p.decided_by IN (a.owner_user_id, a.created_by) \
                OR NOT EXISTS (SELECT 1 FROM agent_call_approvers(e.id) d WHERE d = p.decided_by)) \
           AND EXISTS (SELECT 1 FROM ",
        used_keys!(),
        " JOIN secrets s ON s.org_id = p.org_id AND s.id = used.id WHERE s.environment_id = e.id)"
    ))
    .bind(environment_id)
    .execute(c)
    .await?;
    Ok(())
}

/// Ends the approvals the agent's own people gave, except the caller's: an owner or admin has just set limits on it,
/// and what was let through before does not get past them. Waits for a decision under way.
pub(crate) async fn end_own_passes(
    c: &mut PgConnection,
    agent_id: Uuid,
    people: &AgentPeople,
    me: Option<Uuid>,
) -> Result<(), ApiError> {
    sql::query("SELECT 1 FROM agents WHERE id = $1 FOR UPDATE")
        .bind(agent_id)
        .fetch_optional(&mut *c)
        .await?;
    sql::query(
        "UPDATE agent_approvals SET pass_until = now() \
         WHERE agent_id = $1 AND state = 'approved' AND pass_until > now() \
           AND decided_by IN ($2, $3) AND decided_by IS DISTINCT FROM $4",
    )
    .bind(agent_id)
    .bind(people.person)
    .bind(people.registered_by)
    .bind(me)
    .execute(c)
    .await?;
    Ok(())
}

/// [`end_own_passes`] for every agent the limits of an environment, just set, hold for: whoever set them, since a
/// project's admin may not approve past them for their own agent either. The caller has the environment locked.
pub(crate) async fn end_environment_passes(
    c: &mut PgConnection,
    environment_id: Uuid,
) -> Result<(), ApiError> {
    sql::query(concat!(
        "UPDATE agent_approvals p SET pass_until = now() FROM agents a, environments e \
         WHERE e.id = $1 AND p.org_id = e.org_id AND a.org_id = p.org_id AND a.id = p.agent_id \
           AND p.state = 'approved' AND p.pass_until > now() \
           AND p.decided_by IN (a.owner_user_id, a.created_by) AND ",
        environment_limit_applies!(),
        " AND EXISTS (SELECT 1 FROM ",
        used_keys!(),
        " JOIN secrets s ON s.org_id = p.org_id AND s.id = used.id WHERE s.environment_id = e.id)"
    ))
    .bind(environment_id)
    .execute(c)
    .await?;
    Ok(())
}

/// A SQL condition on an approval `p`: a key it uses is of a production environment.
macro_rules! in_production {
    () => {
        concat!(
            "EXISTS (SELECT 1 FROM ",
            used_keys!(),
            " JOIN secrets s ON s.org_id = p.org_id AND s.id = used.id \
               JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id WHERE e.production)"
        )
    };
}

/// The columns of an approval, its agent and key, then `FROM` and the joins (aliases `p`, `a`, `k`). `$mine` is the
/// parameter with the caller's [`approver_environments`], `$me` the caller's user id.
macro_rules! cols {
    ($mine:literal, $me:literal) => {
        concat!("p.id, p.agent_id, a.name AS agent_name, p.session_id, p.requested_by, p.secret_id, \
     a.owner_user_id, a.created_by, ", asked_by_admin!(), " AS asked_by_admin, ", routed!(), " AS routed, ", chosen!($mine), " AS chosen, agent_call_may_approve(p.id, ", $me, ") AS by_policy, votes.needed AS approvals_needed, votes.given AS approvals_given, k.name AS secret_name, p.preview::text AS preview, p.request_body::text AS request_body, p.target_sha256 IS NOT NULL AS has_target, ", in_production!(), " AS production, p.kind, p.state, p.approve_scope, p.decided_by, p.decided_at, \
     p.decision_note, p.pass_until, p.spent_at, p.expires_at, p.created_at \
     FROM agent_approvals p JOIN agents a ON a.org_id = p.org_id AND a.id = p.agent_id \
     LEFT JOIN secrets k ON k.org_id = p.org_id AND k.id = p.secret_id \
     CROSS JOIN LATERAL agent_call_approvals(p.id) AS votes")
    };
}

fn utc(t: OffsetDateTime) -> OffsetDateTime {
    t.to_offset(time::UtcOffset::UTC)
}

fn approval_from_row(org: &OrgBinding, r: &sql::PgRow) -> Result<AgentApproval, sql::Error> {
    let preview: String = r.try_get("preview")?;
    let mut preview: CallPreview = serde_json::from_str(&preview).unwrap_or(CallPreview {
        method: String::new(),
        host: String::new(),
        path: String::new(),
        action: None,
        truncated: false,
        query: None,
        headers: Vec::new(),
        headers_truncated: false,
        body: None,
    });
    if let Some(column) = r.try_get::<Option<String>, _>("request_body")? {
        let kept = Kept::read(&column);
        preview.query = kept.query;
        preview.headers = kept.headers;
        preview.headers_truncated = kept.headers_truncated;
        preview.body = kept.body;
    }
    let scope: Option<String> = r.try_get("approve_scope")?;
    let terms = Terms::of(&preview, r.try_get("has_target")?, r.try_get("production")?);
    let people = AgentPeople {
        person: r.try_get("owner_user_id")?,
        registered_by: r.try_get("created_by")?,
    };
    let standing = Standing::of_row(r)?;
    Ok(AgentApproval {
        id: r.try_get("id")?,
        agent_id: r.try_get("agent_id")?,
        agent_name: r.try_get("agent_name")?,
        session_id: r.try_get("session_id")?,
        requested_by: r.try_get("requested_by")?,
        secret_id: r.try_get("secret_id")?,
        secret_name: r.try_get("secret_name")?,
        kind: ApprovalKind::parse(r.try_get("kind")?)?,
        preview,
        state: ApprovalState::parse(r.try_get("state")?)?,
        approve_scope: scope.map(|s| {
            if s == "rule" {
                ApproveScope::Rule
            } else {
                ApproveScope::Call
            }
        }),
        decided_by: r.try_get("decided_by")?,
        decided_at: r
            .try_get::<Option<OffsetDateTime>, _>("decided_at")?
            .map(utc),
        decision_note: r.try_get("decision_note")?,
        can_approve: standing.may_approve(org, &people),
        chosen_approvers: standing.routed,
        approvals_needed: r.try_get("approvals_needed")?,
        approvals_given: r.try_get("approvals_given")?,
        can_approve_once: terms.once,
        can_approve_for_a_while: terms.for_a_while,
        pass_until: r
            .try_get::<Option<OffsetDateTime>, _>("pass_until")?
            .map(utc),
        spent_at: r.try_get::<Option<OffsetDateTime>, _>("spent_at")?.map(utc),
        expires_at: utc(r.try_get("expires_at")?),
        created_at: utc(r.try_get("created_at")?),
    })
}

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ApprovalListParams {
    /// Only approvals in this state (`open`, `approved`, `denied`, `expired`).
    pub state: Option<String>,
    /// Only one agent's.
    pub agent_id: Option<Uuid>,
    /// Page size, 1 to 100 (default 50).
    pub limit: Option<u32>,
    /// Opaque cursor: the `next` value of the previous page.
    pub cursor: Option<String>,
}

#[utoipa::path(
    get,
    path = "/v1/agent-approvals",
    operation_id = "list_agent_approvals",
    tag = "agents",
    summary = "List agents' actions that wait for a person's yes",
    description = "Newest first. Workspace owners and admins see every agent's; anyone else sees the approvals of their own agents (the ones they connected or registered) and those they were chosen to approve. An open approval past its end is closed (`expired`) first.",
    params(ApprovalListParams),
    responses(
        (status = 200, description = "A page of approvals", body = Paged<AgentApproval>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(params): ApiQuery<ApprovalListParams>,
) -> Result<Json<Paged<AgentApproval>>, ApiError> {
    let page: Page = PageParams::of(params.limit, params.cursor.clone()).resolve()?;
    let wanted = params
        .state
        .as_deref()
        .map(|s| {
            ApprovalState::parse(s)
                .map_err(|_| ApiError::validation("unknown `state`"))
                .map(ApprovalState::as_str)
        })
        .transpose()?;
    let me = if org.has(Permission::AgentsView) {
        None
    } else {
        Some(org.user.ok_or_else(ApiError::forbidden)?)
    };
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                expire_due(&mut *c, org.org_id).await?;
                let mine = approver_environments(&mut *c, &org).await?;
                let rows = sql::query(concat!(
                    "SELECT ",
                    cols!("$6", "$7"),
                    " WHERE ($1::text IS NULL OR p.state = $1) AND ($2::uuid IS NULL OR p.agent_id = $2) \
                       AND ($3::uuid IS NULL OR a.owner_user_id = $3 OR a.created_by = $3 OR ",
                    chosen!("$6"),
                    ") AND ($4::uuid IS NULL OR p.id < $4) \
                     ORDER BY p.id DESC LIMIT $5"
                ))
                .bind(wanted)
                .bind(params.agent_id)
                .bind(me)
                .bind(page.after)
                .bind(page.fetch())
                .bind(&mine)
                .bind(org.user)
                .fetch_all(&mut *c)
                .await?;
                rows.iter()
                    .map(|r| approval_from_row(&org, r))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(ApiError::from)
            })
        })
        .await?;
    Ok(Json(Paged::new(rows, page, |a| a.id)))
}

/// A person's yes.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ApproveInput {
    /// `call` (default): this exact call, once, within an hour. `rule`: any call to the same method, host and path that the same rule holds, for `hours` or `minutes`; not for a `DELETE`.
    #[serde(default)]
    pub scope: Option<ApproveScope>,
    /// For `rule`: 1 to 24 hours (default 1).
    #[serde(default)]
    pub hours: Option<u8>,
    /// For `rule`, instead of `hours`: 15 to 1440 minutes.
    #[serde(default)]
    #[schema(minimum = 15, maximum = 1440)]
    pub minutes: Option<u16>,
    #[serde(default)]
    #[schema(max_length = 500)]
    pub note: Option<String>,
}

/// A person's no.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DenyInput {
    #[serde(default)]
    #[schema(max_length = 500)]
    pub note: Option<String>,
}

/// Whether a call of this method removes something: approved one call at a time.
fn deletes(method: &str) -> bool {
    method == "DELETE"
}

/// For a user with two-factor authentication on (their own setting, an authenticator app, or a code this sign-in
/// already took): `Err` unless they entered a code in the last few minutes. Anyone else is not asked.
pub(super) async fn fresh_code(state: &AppState, session: &HumanSession) -> Result<(), ApiError> {
    let on = session.email_code_on
        || second_step::is_proven(state.db(), session.user_id, session.sign_in).await?
        || authenticator::is_on(state, session.user_id).await?;
    if on {
        second_step::require_step_up(state, session).await
    } else {
        Ok(())
    }
}

pub(super) fn note_of(note: Option<String>) -> Result<String, ApiError> {
    let note = note.unwrap_or_default();
    if note.chars().count() > 500 || note.chars().any(|c| c.is_control() && c != '\n') {
        return Err(ApiError::validation("`note` is at most 500 characters"));
    }
    Ok(note)
}

/// Decides one open approval: `None` scope denies. `code` is what [`fresh_code`] said, for an approval that asks for
/// one.
async fn decide(
    state: AppState,
    org: OrgBinding,
    approval_id: Uuid,
    scope: Option<(ApproveScope, i32)>,
    code: Result<(), ApiError>,
    note: String,
) -> Result<Json<AgentApproval>, ApiError> {
    let approval = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                expire_due(&mut *c, org.org_id).await?;
                let found: Option<(Uuid, String, String, bool, bool)> = sql::query_as(concat!(
                    "SELECT p.agent_id, p.state, p.preview::text, p.target_sha256 IS NOT NULL, ",
                    in_production!(),
                    " FROM agent_approvals p WHERE p.id = $1 FOR UPDATE OF p",
                ))
                .bind(approval_id)
                .fetch_optional(&mut *c)
                .await?;
                let (agent_id, current, preview, has_target, production) =
                    found.ok_or_else(ApiError::not_found)?;
                let preview: CallPreview = serde_json::from_str(&preview)
                    .map_err(|_| ApiError::bare(crate::problem::Kind::Internal))?;
                let terms = Terms::of(&preview, has_target, production);
                let people = if Standing::read(c, &org, approval_id).await?.chosen {
                    agent_rights::agent_people(c, agent_id)
                        .await?
                        .ok_or_else(ApiError::not_found)?
                } else {
                    agent_rights::require_own_agent(c, &org, agent_id, Permission::AgentsApprove)
                        .await?
                };
                if scope.is_some() {
                    // Limits being set and approvers being chosen right now count: see `end_own_passes`,
                    // `end_environment_passes` and `end_passes_after_choosing`.
                    sql::query(concat!(
                        "SELECT 1 FROM environments e WHERE e.id IN (SELECT s.environment_id FROM agent_approvals p, \
                         LATERAL ",
                        used_keys!(),
                        " JOIN secrets s ON s.id = used.id WHERE p.id = $1 AND s.org_id = p.org_id) \
                         ORDER BY e.id FOR SHARE OF e"
                    ))
                    .bind(approval_id)
                    .fetch_all(&mut *c)
                    .await?;
                    sql::query("SELECT 1 FROM agents WHERE id = $1 FOR SHARE")
                        .bind(agent_id)
                        .fetch_optional(&mut *c)
                        .await?;
                    let standing = Standing::read(c, &org, approval_id).await?;
                    if !standing.may_approve(&org, &people) {
                        return Err(ApiError::new(
                            crate::problem::Kind::Forbidden,
                            if !standing.by_policy {
                                "This environment's approval policy does not take your approval of this call now: you gave it already, or others approve this step."
                            } else if standing.routed {
                                "Approvers were chosen for the environment this call uses, so one of them, or a workspace owner or admin, approves it."
                            } else {
                                "A workspace owner or admin set a limit that asks first on this agent, so someone other than its own user approves this call."
                            },
                        ));
                    }
                }
                if current != "open" {
                    return Err(ApiError::new(
                        crate::problem::Kind::Conflict,
                        "this approval is no longer open",
                    ));
                }
                match scope {
                    Some((ApproveScope::Rule, _)) if !terms.for_a_while => {
                        return Err(ApiError::validation(
                            "this can be approved once, not for a while",
                        ));
                    }
                    Some((ApproveScope::Call, _)) if !terms.once => {
                        return Err(ApiError::validation(
                            "a connection to a database or an SSH server is approved for a while: send `scope` `rule`",
                        ));
                    }
                    Some(_) if terms.code => code?,
                    _ => {}
                }
                // With a policy, one of the approvals it asks for: the call goes through with the last.
                let mut complete = true;
                let mut note = note;
                if let Some((scope, minutes)) = scope {
                    let needed: i32 =
                        sql::query_scalar("SELECT needed FROM agent_call_approvals($1)")
                            .bind(approval_id)
                            .fetch_one(&mut *c)
                            .await?;
                    // Each approver chooses the terms, so the last one's may not be wider than what the others meant.
                    if needed > 1
                        && scope == ApproveScope::Rule
                        && (terms.once || minutes > SHARED_PASS_MINUTES)
                    {
                        return Err(ApiError::validation(if terms.once {
                            "this needs more than one approval, so it is approved once, not for a while"
                        } else {
                            "this needs more than one approval, so it is approved for an hour at most"
                        }));
                    }
                    let given =
                        sql::query("SELECT complete, notes FROM agent_call_approve($1, $2, $3)")
                            .bind(approval_id)
                            .bind(org.user)
                            .bind(&note)
                            .fetch_one(&mut *c)
                            .await?;
                    complete = given.try_get("complete")?;
                    note = given.try_get("notes")?;
                }
                if complete {
                    let (state_to, scope_text, minutes, decision) = match scope {
                        Some((ApproveScope::Call, m)) => ("approved", Some("call"), m, "approved"),
                        Some((ApproveScope::Rule, m)) => ("approved", Some("rule"), m, "approved"),
                        None => ("denied", None, 0, "denied"),
                    };
                    sql::query(
                        "UPDATE agent_approvals SET state = $2, approve_scope = $3, decided_by = $4, decided_at = now(), \
                           decision_note = $5, \
                           pass_until = CASE WHEN $3::text IS NULL THEN NULL ELSE now() + make_interval(mins => $6) END \
                         WHERE id = $1",
                    )
                    .bind(approval_id)
                    .bind(state_to)
                    .bind(scope_text)
                    .bind(org.user)
                    .bind(&note)
                    .bind(minutes)
                    .execute(&mut *c)
                    .await?;
                    let event =
                        audit::agent_approval_decided(org.actor(), agent_id, approval_id, decision);
                    audit::append(c, org.org_id, &event).await?;
                } else {
                    let event = audit::agent_approval_given(org.actor(), agent_id, approval_id);
                    audit::append(c, org.org_id, &event).await?;
                }
                let mine = approver_environments(&mut *c, &org).await?;
                let row = sql::query(concat!("SELECT ", cols!("$2", "$3"), " WHERE p.id = $1"))
                    .bind(approval_id)
                    .bind(&mine)
                    .bind(org.user)
                    .fetch_one(&mut *c)
                    .await?;
                Ok::<_, ApiError>(approval_from_row(&org, &row)?)
            })
        })
        .await?;
    tracing::info!(approval_id = %approval_id, state = approval.state.as_str(), "agent approval decided");
    Ok(Json(approval))
}

#[utoipa::path(
    post,
    path = "/v1/agent-approvals/{approval_id}/approve",
    operation_id = "approve_agent_approval",
    tag = "agents",
    summary = "Let an agent's held call through",
    description = "`call` lets that exact call through once, within an hour; `rule` lets any call to the same method, host and path that the same rule holds through for `hours` (1 to 24) or `minutes` (15 to 1440); a `DELETE` is approved one call at a time (`can_approve_for_a_while`). Approving a `DELETE` in a production environment takes a code entered in the last 10 minutes from a user with two-factor authentication on (`403` step-up-required). The agent calls again. Workspace owners and admins, and the agent's own users: the people who may change its limits. Where an owner or admin set a limit that asks first, the agent's own users may not (`403`, see `can_approve`). Where approvers were chosen (`chosen_approvers`), they may in place of the agent's own users. Where an approval policy asks for several approvals (`approvals_needed`), each user gives one and the answer stays `open` until the last, whose `scope` and time hold; such an approval lasts an hour at most. `409` when it is no longer open.",
    params(("approval_id" = Uuid, Path, description = "Approval id")),
    request_body = ApproveInput,
    responses(
        (status = 200, description = "The approval, approved", body = AgentApproval),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn approve(
    State(state): State<AppState>,
    org: OrgBinding,
    session: Option<HumanSession>,
    ApiPath(approval_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<ApproveInput>,
) -> Result<Json<AgentApproval>, ApiError> {
    let scope = input.scope.unwrap_or(ApproveScope::Call);
    let minutes = match (scope, input.hours, input.minutes) {
        (ApproveScope::Call, None, None) => CALL_PASS_MINUTES,
        (ApproveScope::Call, ..) => {
            return Err(ApiError::validation(
                "`hours` and `minutes` are for `rule` only",
            ));
        }
        (ApproveScope::Rule, Some(_), Some(_)) => {
            return Err(ApiError::validation("give `hours` or `minutes`, not both"));
        }
        (ApproveScope::Rule, None, Some(m)) => i32::from(m),
        (ApproveScope::Rule, hours, None) => i32::from(hours.unwrap_or(1)) * 60,
    };
    if !RULE_PASS_MINUTES.contains(&minutes) {
        return Err(ApiError::validation(
            "`hours` is 1 to 24, or `minutes` 15 to 1440",
        ));
    }
    let note = note_of(input.note)?;
    // Read before the transaction, and answered only for an approval that asks for it.
    let code = match &session {
        Some(s) => fresh_code(&state, s).await,
        None if org.dev => Ok(()),
        None => Err(ApiError::forbidden()),
    };
    decide(state, org, approval_id, Some((scope, minutes)), code, note).await
}

#[utoipa::path(
    post,
    path = "/v1/agent-approvals/{approval_id}/deny",
    operation_id = "deny_agent_approval",
    tag = "agents",
    summary = "Refuse an agent's held call",
    description = "The same call is refused for an hour without a new approval. Workspace owners and admins, the agent's own users and the users chosen to approve its calls. `409` when it is no longer open.",
    params(("approval_id" = Uuid, Path, description = "Approval id")),
    request_body = DenyInput,
    responses(
        (status = 200, description = "The approval, denied", body = AgentApproval),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn deny(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(approval_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<DenyInput>,
) -> Result<Json<AgentApproval>, ApiError> {
    let note = note_of(input.note)?;
    decide(state, org, approval_id, None, Ok(()), note).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_preview_is_a_method_a_host_and_a_path() {
        let p = |m: &str, h: &str, path: &str| CallPreview {
            method: m.into(),
            host: h.into(),
            path: path.into(),
            action: None,
            truncated: false,
            query: None,
            headers: Vec::new(),
            headers_truncated: false,
            body: None,
        };
        assert!(p("DELETE", "api.github.com", "/repos/x").check().is_ok());
        assert!(p("delete", "api.github.com", "/repos/x").check().is_err());
        assert!(p("GET", "api.github.com", "/x?token=1").check().is_err());
        assert!(p("GET", "", "/").check().is_err());
        assert!(p("GET", "h", "relative").check().is_err());
        let with = |text: &str| CallPreview {
            body: Some(CallBody {
                text: Some(text.into()),
                bytes: 9,
                truncated: false,
                redacted: false,
            }),
            ..p("POST", "h", "/")
        };
        assert!(with("{\n\t\"a\": 1\n}").check().is_ok());
        assert!(with("a\u{0}").check().is_err());
        assert!(with(&"a".repeat(MAX_BODY_TEXT + 1)).check().is_err());
        let query = |text: &str| CallPreview {
            query: Some(CallQuery {
                text: text.into(),
                truncated: false,
                redacted: false,
            }),
            ..p("GET", "h", "/")
        };
        assert!(query("all=true\nn=1").check().is_ok());
        assert!(query("a\u{0}").check().is_err());
        assert!(query(&"a".repeat(MAX_QUERY_TEXT + 1)).check().is_err());
        let headers = |n: usize, value: &str| CallPreview {
            headers: vec![
                CallHeader {
                    name: "x-a".into(),
                    text: value.into(),
                    truncated: false,
                };
                n
            ],
            ..p("GET", "h", "/")
        };
        assert!(headers(MAX_HEADERS, "1").check().is_ok());
        assert!(headers(MAX_HEADERS + 1, "1").check().is_err());
        assert!(
            headers(2, &"a".repeat(MAX_HEADERS_TEXT / 2))
                .check()
                .is_err()
        );
        assert!(headers(1, "a\u{0}").check().is_err());
        // What a call says is in no debug output.
        for said in [
            with("canary-body"),
            query("canary=1"),
            headers(1, "canary-header"),
        ] {
            assert!(!format!("{said:?}").contains("canary"));
        }
    }

    #[test]
    fn an_approval_opened_before_headers_were_kept_still_shows_its_body() {
        let old =
            Kept::read(r#"{"text": "a=1", "bytes": 3, "truncated": false, "redacted": false}"#);
        assert_eq!(old.body.and_then(|b| b.text).as_deref(), Some("a=1"));
        assert!(old.query.is_none() && old.headers.is_empty());
    }

    #[test]
    fn only_a_lowercase_sha256_and_a_visible_operation_are_taken() {
        assert!(sha_ok(&"0f".repeat(32)));
        assert!(!sha_ok(&"0F".repeat(32)));
        assert!(operation_ok("op-1"));
        assert!(!operation_ok("op 1"));
        assert!(!operation_ok(&"a".repeat(129)));
    }
}
