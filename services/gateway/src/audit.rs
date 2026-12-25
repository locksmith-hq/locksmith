//! Relay audit events in the org's ledger (S5 design decisions 5 and 6).
//!
//! The gateway appends through the control plane's `POST /internal/v1/audit/events` with the
//! service token ([`HttpAudit`]), so each org has one chain. Per relay call:
//! - a refusal before the attempt (no grant, grants unreadable, no binding or wrong origin,
//!   private address) appends one `relay.denied` event;
//! - an allowed call appends `relay.attempt` (outcome `pending`) before the material fetch and
//!   key unwrap, and is refused with `503` if that append fails; after the upstream call (or a
//!   failure after the attempt) it appends `relay.outcome` naming the attempt's id, retried up to
//!   3 times. The control plane makes the outcome idempotent on that id.
//!
//! An event holds ids, closed codes, numbers and the upstream host only. The host is sent only
//! once the URL's origin has matched the secret's binding (configuration, not caller input), so
//! a refused caller's host never reaches the ledger.
//!
//! Every `/mcp` tool call also appends one `mcp.call` event (m1-remote-mcp task 3.4): the agent,
//! the tool (a registry name, else `unknown`), the outcome and a static reason; never arguments
//! or results. A ledger that cannot take it is logged and does not fail the call (the relay and
//! credential events behind a tool already fail closed).
//!
//! Every call through the MCP upstream proxy appends `mcp.upstream_call` events the same way
//! (m2-mcp-gateway task 4.2, [`McpUpstreamEvent`]): see `mcp_upstream::audit`.
//!
//! An agent MCP `issue_short_lived_credential` call (m1-remote-mcp task 3.3) appends one
//! `credential.issued` event before the credential becomes usable: the agent, the secret, the
//! credential's id and its expiry. Never the credential. Nothing here holds the value, a header, a
//! body, a path or the query string. `gateway_audit` is read-only legacy (migration 0009).

use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use ls_mcp_server::upstream::ToolDecision;

use crate::decrypt::{BoxFuture, ControlPlane, Internal};
use crate::mcp_upstream::hop::HopError;

/// Largest append response read (`{"id": ..., "seq": ...}` or a problem body).
const MAX_APPEND_RESPONSE: usize = 16 * 1024;

/// The append endpoint, relative to the control-plane base URL.
const EVENTS_PATH: &str = "internal/v1/audit/events";
const MCP_CALLS_PATH: &str = "internal/v1/mcp/agent-calls";
const MCP_UPSTREAM_CALLS_PATH: &str = "internal/v1/mcp/upstream-calls";

/// What happened to one relay attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The upstream answered and the redacted response was returned.
    Ok,
    /// The agent holds no unexpired relay grant for the secret (S4 task 2.2).
    NoGrant,
    /// The agent's grants could not be read; refused (fail closed).
    GrantsUnavailable,
    /// No binding for the secret, or the target's origin is not the binding's.
    Denied,
    /// The host resolves to a private, loopback, link-local or metadata address.
    DeniedAddress,
    /// The control plane did not return the material.
    MaterialError,
    /// The data key did not unwrap or the ciphertext did not open.
    DecryptFailed,
    /// A credential made when it is used could not be made ([`crate::credential`]); no stored secret was involved.
    CredentialUnavailable,
    /// The value cannot be placed in the binding's header.
    InjectFailed,
    /// DNS failed or the connection was refused.
    UpstreamUnreachable,
    UpstreamTimeout,
    UpstreamError,
    /// The response could not be scanned safely (encoding, size), so it was withheld.
    RedactionFailed,
    /// The `relay.attempt` event could not be appended; refused before any unwrap. Never sent
    /// to the ledger (the ledger was not reachable); logs and spans only.
    AuditUnavailable,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::NoGrant => "no_grant",
            Self::GrantsUnavailable => "grants_unavailable",
            Self::Denied => "denied",
            Self::DeniedAddress => "denied_address",
            Self::MaterialError => "material_error",
            Self::DecryptFailed => "decrypt_failed",
            Self::CredentialUnavailable => "credential_unavailable",
            Self::InjectFailed => "inject_failed",
            Self::UpstreamUnreachable => "upstream_unreachable",
            Self::UpstreamTimeout => "upstream_timeout",
            Self::UpstreamError => "upstream_error",
            Self::RedactionFailed => "redaction_failed",
            Self::AuditUnavailable => "audit_unavailable",
        }
    }

    /// A policy refusal, recorded as `relay.denied`.
    pub fn is_denial(self) -> bool {
        matches!(
            self,
            Self::NoGrant | Self::GrantsUnavailable | Self::Denied | Self::DeniedAddress
        )
    }

    /// Whether the URL's origin matched the secret's binding before this outcome, so the host
    /// is configuration rather than caller input and may be recorded.
    pub fn origin_checked(self) -> bool {
        !matches!(self, Self::NoGrant | Self::GrantsUnavailable | Self::Denied)
    }
}

/// The kind of a relay event, with its outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    /// Before the material fetch and key unwrap; outcome `pending`.
    Attempt,
    /// After the upstream call or a failure after the attempt.
    Outcome(Outcome),
    /// A refusal before any attempt (`Outcome::is_denial`).
    Denied(Outcome),
    /// A Git clone or fetch through `/git/...` (D1), one event per call with its final outcome.
    GitFetch(Outcome),
    /// A Git push through `/git/...` (D1), one event per call with its final outcome.
    GitPush(Outcome),
    /// A refused Git call (`Outcome::is_denial`).
    GitDenied(Outcome),
    /// A login to an SSH server was signed; written before the signature is answered.
    SshSigned,
    /// A login that was not signed; never `ok` or `pending`.
    SshDenied(Outcome),
    /// A refused session on the Postgres listener (D3), after the agent token verified
    /// (`Outcome::is_denial`).
    DbDenied(Outcome),
    /// A relayed Postgres session was established (D3); written before the upstream connect, and
    /// the session is refused if the append fails.
    DbOpened,
    /// A relayed Postgres session ended (D3), with why and how much.
    DbClosed(SessionClose),
    /// A short-lived credential was issued (outcome `ok`); the event carries [`Issued`].
    CredentialIssued,
}

/// Why a relayed Postgres session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    ClientClosed,
    UpstreamClosed,
    /// The grant behind the session was revoked or expired.
    Revoked,
    /// The agent token expired.
    Expired,
    Error,
}

impl CloseReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClientClosed => "client_closed",
            Self::UpstreamClosed => "upstream_closed",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::Error => "error",
        }
    }
}

/// The `db.session.closed` payload: a reason and numbers, never query text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionClose {
    pub reason: CloseReason,
    pub duration_ms: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

impl EventKind {
    fn wire(self) -> (&'static str, &'static str) {
        match self {
            Self::Attempt => ("relay.attempt", "pending"),
            Self::Outcome(o) => ("relay.outcome", o.as_str()),
            Self::Denied(o) => ("relay.denied", o.as_str()),
            Self::GitFetch(o) => ("git.fetch", o.as_str()),
            Self::GitPush(o) => ("git.push", o.as_str()),
            Self::GitDenied(o) => ("git.denied", o.as_str()),
            Self::SshSigned => ("ssh.login.signed", "ok"),
            Self::SshDenied(o) => ("ssh.login.denied", o.as_str()),
            Self::DbDenied(o) => ("db.session.denied", o.as_str()),
            Self::DbOpened => ("db.session.opened", "ok"),
            Self::DbClosed(_) => ("db.session.closed", "ok"),
            Self::CredentialIssued => ("credential.issued", "ok"),
        }
    }
}

/// The upstream method, when it is one the ledger names. Others are recorded without a method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
    Options,
}

impl Method {
    pub fn from_http(m: &reqwest::Method) -> Option<Self> {
        Some(match *m {
            reqwest::Method::GET => Self::Get,
            reqwest::Method::HEAD => Self::Head,
            reqwest::Method::POST => Self::Post,
            reqwest::Method::PUT => Self::Put,
            reqwest::Method::PATCH => Self::Patch,
            reqwest::Method::DELETE => Self::Delete,
            reqwest::Method::OPTIONS => Self::Options,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Options => "OPTIONS",
        }
    }
}

/// One relay event. Ids, codes, numbers and a binding-checked host: never a value, header,
/// body, path or query string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayEvent {
    pub kind: EventKind,
    /// The agent whose verified token made the call.
    pub agent_id: Uuid,
    pub secret_id: Uuid,
    /// The secret version; `0`, and not sent, for `credential.issued`, which is not version-bound, and for a cloud
    /// role, which has no versions.
    pub version: u32,
    pub method: Option<Method>,
    /// The upstream host (no port), set only when the origin matched the binding.
    pub host: Option<String>,
    /// The upstream port, when the URL names one and the host is set.
    pub port: Option<u16>,
    /// Upstream HTTP status, when a response was received.
    pub status: Option<u16>,
    /// The attempt this outcome closes (the attempt event's id).
    pub attempt_id: Option<Uuid>,
    /// For [`EventKind::CredentialIssued`] only: which credential, and until when.
    pub issued: Option<Issued>,
    /// The verified token's `jti`: the control plane tags the event with the session it belongs
    /// to. Never stored in the ledger.
    pub token_jti: Option<Uuid>,
    /// The upstream is one of the install's internal hosts ([`crate::internal_hosts`]): recorded
    /// as `network: internal`. Only with a host.
    pub internal: bool,
    /// What refused the call when `denied` alone does not say it (a limit, an approval, a missing binding): the
    /// answer's error slug. Only with a refusal.
    pub refused_by: Option<&'static str>,
    /// The approval that let the call through (`apv_...`). Only with [`EventKind::Attempt`] and
    /// [`EventKind::Outcome`].
    pub approval_id: Option<String>,
}

/// What a `credential.issued` event records about the credential: its id and expiry, never the
/// credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Issued {
    pub credential_id: Uuid,
    /// Unix seconds.
    pub expires_at: i64,
}

/// Why an append failed. Carries no response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditError {
    /// No answer, a timeout or a `5xx`: worth retrying (outcomes only; the control plane makes
    /// them idempotent).
    Unavailable,
    /// The control plane refused the event or the token (`4xx`), or answered nonsense:
    /// retrying the same request cannot help.
    Rejected,
}

impl std::fmt::Display for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "audit ledger unavailable",
            Self::Rejected => "audit event refused",
        })
    }
}

impl std::error::Error for AuditError {}

/// Appends relay events. Returns the stored event's id (an attempt's id keys its outcome).
pub trait AuditSink: Send + Sync {
    fn append(&self, ev: RelayEvent) -> BoxFuture<'_, Result<Uuid, AuditError>>;

    /// Append an event of cloud credentials handed out or refused.
    fn append_cloud(&self, ev: CloudEvent) -> BoxFuture<'_, Result<Uuid, AuditError>>;

    /// Append the `mcp.call` event for one `/mcp` tool call (m1-remote-mcp task 3.4).
    fn append_mcp_call(&self, ev: McpCallEvent) -> BoxFuture<'_, Result<Uuid, AuditError>>;

    /// Append an `mcp.upstream_call` or `mcp.upstream_outcome` event for one call through the MCP
    /// upstream proxy (m2-mcp-gateway task 4.2). An outcome is idempotent on its `attempt_id`.
    fn append_mcp_upstream(&self, ev: McpUpstreamEvent) -> BoxFuture<'_, Result<Uuid, AuditError>>;
}

/// Which of the two upstream-call events an [`McpUpstreamEvent`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpUpstreamPhase {
    /// `mcp.upstream_call`: `pending` before forwarding, or `denied` alone for a refusal.
    Call,
    /// `mcp.upstream_outcome`: `ok` or `error`, linked to its call by `attempt_id`.
    Outcome,
    /// `mcp.input_required`: the upstream (or the gateway) asked the agent's user something; `ok`, or `denied` when
    /// the questions were refused before reaching the agent.
    InputRequired,
    /// `mcp.input_answered`: the agent came back with the user's answers; `ok`, or `denied` when they were refused.
    InputAnswered,
    /// `mcp.skill_load`: an agent loaded a skill (`skills/get`); `ok`, or `denied`.
    SkillLoad,
    /// `mcp.skill_file_read`: an agent read one of a skill's files; `ok`, `denied`, or `error` when the hop failed.
    SkillFileRead,
}

impl McpUpstreamPhase {
    fn as_str(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::Outcome => "outcome",
            Self::InputRequired => "input_required",
            Self::InputAnswered => "input_answered",
            Self::SkillLoad => "skill_load",
            Self::SkillFileRead => "skill_file_read",
        }
    }
}

/// What an `mcp.input_required` or `mcp.input_answered` event records: counts, a link's host and the user's action.
/// Never the questions, the answers or a link's path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpInputDetail {
    /// The round of the call, from 1.
    pub round: u32,
    pub forms: u32,
    pub links: u32,
    pub fields: u32,
    /// The host of the first link.
    pub link_host: Option<String>,
    /// `accept`, `decline` or `cancel` (answers only).
    pub action: Option<&'static str>,
}

/// How an upstream call stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpUpstreamOutcome {
    Pending,
    Ok,
    Denied,
    Error,
}

impl McpUpstreamOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Ok => "ok",
            Self::Denied => "denied",
            Self::Error => "error",
        }
    }
}

/// Why an upstream call was refused or failed: a closed set of static codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpUpstreamReason {
    /// The policy decided `hide` for the tool, or did not name it.
    Hide,
    Deny,
    Hold,
    /// The tool is not in the upstream's catalogue.
    UnknownTool,
    /// The tool policy could not decide.
    PolicyUnavailable,
    /// The upstream's catalogue could not be fetched.
    CatalogueUnavailable,
    /// The hop failed after the call was forwarded (or while trying to).
    Hop(HopError),
    /// Questions or answers were refused by the elicitation checks.
    Input(crate::mcp_upstream::elicit::ElicitError),
    /// A skill or its file was refused by the skill checks.
    Skill(crate::mcp_upstream::skills::SkillError),
}

impl McpUpstreamReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hide => "hide",
            Self::Deny => "deny",
            Self::Hold => "hold",
            Self::UnknownTool => "unknown_tool",
            Self::PolicyUnavailable => "policy_unavailable",
            Self::CatalogueUnavailable => "catalogue_unavailable",
            Self::Hop(e) => e.slug(),
            Self::Input(e) => e.slug(),
            Self::Skill(e) => e.slug(),
        }
    }
}

/// One MCP upstream proxy call event: who, which upstream and tool, the decision and how it
/// stands. No arguments, no result, no credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpUpstreamEvent {
    pub phase: McpUpstreamPhase,
    pub agent_id: Uuid,
    /// The upstream's configured name.
    pub upstream: String,
    /// A catalogue tool name, else `unknown`.
    pub tool: String,
    pub decision: ToolDecision,
    pub outcome: McpUpstreamOutcome,
    pub reason: Option<McpUpstreamReason>,
    /// The `pending` call event's id, on an outcome.
    pub attempt_id: Option<Uuid>,
    /// The verified token's `jti` (the session the call belongs to).
    pub token_jti: Option<Uuid>,
    /// The access rule that decided the call, when the server's rules did.
    pub rule_id: Option<Uuid>,
    /// On the input phases.
    pub input: Option<McpInputDetail>,
}

#[derive(Serialize)]
struct WireMcpUpstream<'a> {
    phase: &'static str,
    agent_id: Uuid,
    upstream: &'a str,
    tool: &'a str,
    decision: &'static str,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attempt_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_jti: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    input: Option<WireMcpInput<'a>>,
}

#[derive(Serialize)]
struct WireMcpInput<'a> {
    round: u32,
    forms: u32,
    links: u32,
    fields: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    link_host: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<&'static str>,
}

/// The cloud whose credentials were asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cloud {
    /// The bound region (configuration, validated at load).
    Aws {
        region: String,
    },
    Gcp,
}

/// What happened to one `POST /v1/aws/credentials` or `/v1/gcp/credentials` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloudEventKind {
    /// Credentials were issued and returned; outcome `ok`.
    Issued,
    /// Refused or failed; never `ok` or `pending`.
    Denied(Outcome),
}

impl CloudEventKind {
    fn wire(self, cloud: &Cloud) -> (&'static str, &'static str) {
        match (self, cloud) {
            (Self::Issued, Cloud::Aws { .. }) => ("aws.credentials.issued", "ok"),
            (Self::Denied(o), Cloud::Aws { .. }) => ("aws.credentials.denied", o.as_str()),
            (Self::Issued, Cloud::Gcp) => ("gcp.credentials.issued", "ok"),
            (Self::Denied(o), Cloud::Gcp) => ("gcp.credentials.denied", o.as_str()),
        }
    }
}

/// How an agent MCP call ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpOutcome {
    Ok,
    Denied,
    Error,
}

impl McpOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Denied => "denied",
            Self::Error => "error",
        }
    }
}

/// One event of cloud credentials: the binding (its secret id names the bound role or service account), the AWS region,
/// the clamped duration and the outcome. Never a key, a secret, a token, a policy or the cloud's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudEvent {
    pub kind: CloudEventKind,
    pub agent_id: Uuid,
    /// The binding's secret or cloud role (the event's target).
    pub secret_id: Uuid,
    pub cloud: Cloud,
    /// The credential lifetime, once clamped.
    pub duration_secs: Option<u32>,
    /// The verified token's `jti` (the session the call belongs to).
    pub token_jti: Option<Uuid>,
    /// The approval that let held credentials through (`apv_...`).
    pub approval_id: Option<String>,
}

/// The wire body of a cloud credentials event on `POST /internal/v1/audit/events`.
#[derive(Serialize)]
struct WireCloudEvent {
    kind: &'static str,
    outcome: &'static str,
    agent_id: Uuid,
    secret_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_secs: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_jti: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    approval_id: Option<String>,
}

/// Why a call was refused or failed: a closed set of static codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpReason {
    ToolOff,
    InvalidArguments,
    ToolError,
    SettingsUnavailable,
}

impl McpReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::ToolOff => "tool_off",
            Self::InvalidArguments => "invalid_arguments",
            Self::ToolError => "tool_error",
            Self::SettingsUnavailable => "settings_unavailable",
        }
    }
}

/// One agent MCP call: who, which tool (a registry name or `unknown`, never client text) and how
/// it ended. No arguments, no result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpCallEvent {
    pub agent_id: Uuid,
    pub tool: &'static str,
    pub outcome: McpOutcome,
    pub reason: Option<McpReason>,
    /// The verified token's `jti` (the session the call belongs to).
    pub token_jti: Option<Uuid>,
}

#[derive(Serialize)]
struct WireMcpCall {
    agent_id: Uuid,
    tool: &'static str,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_jti: Option<Uuid>,
}

/// The wire body of `POST /internal/v1/audit/events` (`NewRelayEvent` in `openapi.json`).
#[derive(Serialize)]
struct WireEvent {
    kind: &'static str,
    outcome: &'static str,
    agent_id: Uuid,
    secret_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    method: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attempt_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes_in: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes_out: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_jti: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refused_by: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    approval_id: Option<String>,
}

#[derive(Deserialize)]
struct Appended {
    id: Uuid,
}

/// Appends through the control plane with the gateway service token (the org header is the
/// gateway's org).
pub struct HttpAudit {
    control_plane: Arc<ControlPlane>,
}

impl HttpAudit {
    pub fn new(control_plane: Arc<ControlPlane>) -> Self {
        Self { control_plane }
    }

    async fn post_cloud(&self, ev: CloudEvent) -> Result<Uuid, AuditError> {
        if ev.kind == CloudEventKind::Denied(Outcome::AuditUnavailable)
            || ev.kind == CloudEventKind::Denied(Outcome::Ok)
        {
            return Err(AuditError::Rejected);
        }
        let (kind, outcome) = ev.kind.wire(&ev.cloud);
        let mut wire = WireCloudEvent {
            kind,
            outcome,
            agent_id: ev.agent_id,
            secret_id: ev.secret_id,
            region: match ev.cloud {
                Cloud::Aws { region } => Some(region),
                Cloud::Gcp => None,
            },
            duration_secs: ev.duration_secs,
            token_jti: ev.token_jti,
            approval_id: ev.approval_id,
        };
        let body = serde_json::to_vec(&wire).map_err(|_| AuditError::Rejected)?;
        let sent = self.append_to(EVENTS_PATH, body, &[200, 201]).await;
        // As for a relay event: an older API records it without the approval.
        if sent == Err(AuditError::Rejected) && wire.approval_id.take().is_some() {
            let body = serde_json::to_vec(&wire).map_err(|_| AuditError::Rejected)?;
            return self.append_to(EVENTS_PATH, body, &[200, 201]).await;
        }
        sent
    }

    async fn post(&self, ev: RelayEvent) -> Result<Uuid, AuditError> {
        // Never a ledger outcome: the ledger was unreachable when it happened.
        if let EventKind::Outcome(Outcome::AuditUnavailable)
        | EventKind::Denied(Outcome::AuditUnavailable)
        | EventKind::GitFetch(Outcome::AuditUnavailable)
        | EventKind::GitPush(Outcome::AuditUnavailable)
        | EventKind::GitDenied(Outcome::AuditUnavailable)
        | EventKind::SshDenied(Outcome::AuditUnavailable)
        | EventKind::DbDenied(Outcome::AuditUnavailable) = ev.kind
        {
            return Err(AuditError::Rejected);
        }
        let (kind, outcome) = ev.kind.wire();
        let closed = match ev.kind {
            EventKind::DbClosed(c) => Some(c),
            _ => None,
        };
        let network = (ev.internal && ev.host.is_some()).then_some("internal");
        let mut wire = WireEvent {
            kind,
            outcome,
            agent_id: ev.agent_id,
            secret_id: ev.secret_id,
            // A short-lived credential is scoped to the secret, not to one version, and a cloud role has none.
            version: (ev.kind != EventKind::CredentialIssued && ev.version != 0)
                .then_some(ev.version),
            method: ev.method.map(Method::as_str),
            host: ev.host,
            port: ev.port,
            status: ev.status,
            attempt_id: ev.attempt_id,
            reason: closed.map(|c| c.reason.as_str()),
            duration_ms: closed.map(|c| c.duration_ms),
            bytes_in: closed.map(|c| c.bytes_in),
            bytes_out: closed.map(|c| c.bytes_out),
            credential_id: ev.issued.map(|i| i.credential_id),
            expires_at: ev.issued.map(|i| i.expires_at),
            token_jti: ev.token_jti,
            network,
            refused_by: ev.refused_by,
            approval_id: ev.approval_id,
        };
        let body = serde_json::to_vec(&wire).map_err(|_| AuditError::Rejected)?;
        // 201 appended; 200 an outcome already stored for this attempt (a retry).
        let sent = self.append_to(EVENTS_PATH, body, &[200, 201]).await;
        // An API older than this gateway does not know these fields: the event is recorded without them, never lost.
        let newer = wire.refused_by.take().is_some() | wire.approval_id.take().is_some();
        if sent == Err(AuditError::Rejected) && newer {
            let body = serde_json::to_vec(&wire).map_err(|_| AuditError::Rejected)?;
            return self.append_to(EVENTS_PATH, body, &[200, 201]).await;
        }
        sent
    }
}

impl HttpAudit {
    /// POST `body` to the control plane's append `path`. A status in `ok` is an append (its body
    /// must parse); `5xx` and an unreachable control plane are `Unavailable` (retried by the
    /// caller); anything else is `Rejected`. The fail-closed mapping for every audit append.
    async fn append_to(&self, path: &str, body: Vec<u8>, ok: &[u16]) -> Result<Uuid, AuditError> {
        let (status, resp) = self
            .control_plane
            .internal_post_json(path, body, MAX_APPEND_RESPONSE)
            .await
            .map_err(|e| match e {
                Internal::Unavailable => AuditError::Unavailable,
                _ => AuditError::Rejected,
            })?;
        match status {
            s if ok.contains(&s) => serde_json::from_slice::<Appended>(&resp)
                .map(|a| a.id)
                .map_err(|_| AuditError::Rejected),
            500..=599 => Err(AuditError::Unavailable),
            _ => Err(AuditError::Rejected),
        }
    }

    async fn post_mcp_call(&self, ev: McpCallEvent) -> Result<Uuid, AuditError> {
        let body = serde_json::to_vec(&WireMcpCall {
            agent_id: ev.agent_id,
            tool: ev.tool,
            outcome: ev.outcome.as_str(),
            reason: ev.reason.map(McpReason::as_str),
            token_jti: ev.token_jti,
        })
        .map_err(|_| AuditError::Rejected)?;
        self.append_to(MCP_CALLS_PATH, body, &[201]).await
    }

    async fn post_mcp_upstream(&self, ev: McpUpstreamEvent) -> Result<Uuid, AuditError> {
        let body = serde_json::to_vec(&WireMcpUpstream {
            phase: ev.phase.as_str(),
            agent_id: ev.agent_id,
            upstream: &ev.upstream,
            tool: &ev.tool,
            decision: ev.decision.as_str(),
            outcome: ev.outcome.as_str(),
            reason: ev.reason.map(McpUpstreamReason::as_str),
            attempt_id: ev.attempt_id,
            token_jti: ev.token_jti,
            rule_id: ev.rule_id,
            input: ev.input.as_ref().map(|i| WireMcpInput {
                round: i.round,
                forms: i.forms,
                links: i.links,
                fields: i.fields,
                link_host: i.link_host.as_deref(),
                action: i.action,
            }),
        })
        .map_err(|_| AuditError::Rejected)?;
        // 201 appended; 200 an outcome already stored for this attempt (a retry).
        self.append_to(MCP_UPSTREAM_CALLS_PATH, body, &[200, 201])
            .await
    }
}

impl AuditSink for HttpAudit {
    fn append(&self, ev: RelayEvent) -> BoxFuture<'_, Result<Uuid, AuditError>> {
        Box::pin(self.post(ev))
    }

    fn append_cloud(&self, ev: CloudEvent) -> BoxFuture<'_, Result<Uuid, AuditError>> {
        Box::pin(self.post_cloud(ev))
    }

    fn append_mcp_call(&self, ev: McpCallEvent) -> BoxFuture<'_, Result<Uuid, AuditError>> {
        Box::pin(self.post_mcp_call(ev))
    }

    fn append_mcp_upstream(&self, ev: McpUpstreamEvent) -> BoxFuture<'_, Result<Uuid, AuditError>> {
        Box::pin(self.post_mcp_upstream(ev))
    }
}

/// In-memory sink for unit tests. `fail` fails every append, `fail_attempts` every
/// `relay.attempt`, `fail_outcomes_first` the first that many `relay.outcome` appends
/// (`Unavailable`, so they are retried).
#[derive(Default)]
pub struct MemoryAudit {
    pub events: Mutex<Vec<(Uuid, RelayEvent)>>,
    pub fail: bool,
    pub fail_attempts: bool,
    pub fail_outcomes_first: Mutex<usize>,
    /// Every append tried, failed ones included.
    pub tries: Mutex<usize>,
    /// Stored AWS events (D2); `fail` fails these too.
    pub cloud_events: Mutex<Vec<CloudEvent>>,
    /// The `mcp.call` events appended.
    pub mcp_calls: Mutex<Vec<McpCallEvent>>,
    /// The upstream-call events appended, with the ids the sink gave them. `fail` fails these
    /// too.
    pub mcp_upstream: Mutex<Vec<(Uuid, McpUpstreamEvent)>>,
    /// Fail every `mcp.upstream_call` append.
    pub fail_upstream_calls: bool,
    /// Fail the first that many `mcp.upstream_outcome` appends (`Unavailable`, so retried).
    pub fail_upstream_outcomes_first: Mutex<usize>,
    /// Every upstream-call append tried, failed ones included.
    pub upstream_tries: Mutex<usize>,
}

impl MemoryAudit {
    /// The upstream-call events with the ids the sink gave them, in order.
    pub fn mcp_upstream(&self) -> Vec<(Uuid, McpUpstreamEvent)> {
        self.mcp_upstream
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Every upstream-call append tried.
    pub fn upstream_tries(&self) -> usize {
        *self
            .upstream_tries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// The `mcp.call` events in order.
    pub fn mcp_calls(&self) -> Vec<McpCallEvent> {
        self.mcp_calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The stored events in order.
    pub fn events(&self) -> Vec<RelayEvent> {
        self.stored().into_iter().map(|(_, e)| e).collect()
    }

    /// The stored events with the ids the sink gave them.
    pub fn stored(&self) -> Vec<(Uuid, RelayEvent)> {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn tries(&self) -> usize {
        *self.tries.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The stored AWS events in order.
    pub fn cloud_events(&self) -> Vec<CloudEvent> {
        self.cloud_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl AuditSink for MemoryAudit {
    fn append_mcp_upstream(&self, ev: McpUpstreamEvent) -> BoxFuture<'_, Result<Uuid, AuditError>> {
        *self
            .upstream_tries
            .lock()
            .unwrap_or_else(|e| e.into_inner()) += 1;
        let result = {
            let mut first = self
                .fail_upstream_outcomes_first
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let outcome = ev.phase == McpUpstreamPhase::Outcome;
            if self.fail || (self.fail_upstream_calls && !outcome) {
                Err(AuditError::Unavailable)
            } else if outcome && *first > 0 {
                *first -= 1;
                Err(AuditError::Unavailable)
            } else {
                let mut stored = self.mcp_upstream.lock().unwrap_or_else(|e| e.into_inner());
                // Idempotent on the attempt, as the control plane is.
                let existing = ev.attempt_id.and_then(|a| {
                    stored
                        .iter()
                        .find(|(_, e)| {
                            e.phase == McpUpstreamPhase::Outcome && e.attempt_id == Some(a)
                        })
                        .map(|(id, _)| *id)
                });
                match existing {
                    Some(id) => Ok(id),
                    None => {
                        let id = Uuid::now_v7();
                        stored.push((id, ev));
                        Ok(id)
                    }
                }
            }
        };
        Box::pin(async move { result })
    }

    fn append_mcp_call(&self, ev: McpCallEvent) -> BoxFuture<'_, Result<Uuid, AuditError>> {
        let result = if self.fail {
            Err(AuditError::Unavailable)
        } else {
            self.mcp_calls
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(ev);
            Ok(Uuid::now_v7())
        };
        Box::pin(async move { result })
    }

    fn append(&self, ev: RelayEvent) -> BoxFuture<'_, Result<Uuid, AuditError>> {
        *self.tries.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        let result = {
            let mut first = self
                .fail_outcomes_first
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let outcome = matches!(ev.kind, EventKind::Outcome(_));
            if self.fail || (self.fail_attempts && ev.kind == EventKind::Attempt) {
                Err(AuditError::Unavailable)
            } else if outcome && *first > 0 {
                *first -= 1;
                Err(AuditError::Unavailable)
            } else {
                let id = Uuid::now_v7();
                self.events
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push((id, ev));
                Ok(id)
            }
        };
        Box::pin(async move { result })
    }

    fn append_cloud(&self, ev: CloudEvent) -> BoxFuture<'_, Result<Uuid, AuditError>> {
        *self.tries.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        let result = if self.fail {
            Err(AuditError::Unavailable)
        } else {
            self.cloud_events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(ev);
            Ok(Uuid::now_v7())
        };
        Box::pin(async move { result })
    }
}

#[cfg(test)]
mod append_tests {
    use super::*;
    use url::Url;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const ORG: Uuid = Uuid::from_u128(1);
    const ID: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000aa);

    fn sink(base: &str) -> HttpAudit {
        HttpAudit::new(Arc::new(
            ControlPlane::new(Url::parse(base).unwrap(), ORG, "t".to_owned().into()).unwrap(),
        ))
    }

    fn relay_event() -> RelayEvent {
        RelayEvent {
            kind: EventKind::CredentialIssued,
            agent_id: Uuid::from_u128(2),
            secret_id: Uuid::from_u128(3),
            version: 0,
            method: None,
            host: None,
            port: None,
            status: None,
            attempt_id: None,
            issued: None,
            token_jti: Some(Uuid::from_u128(4)),
            internal: false,
            refused_by: None,
            approval_id: None,
        }
    }

    fn mcp_event() -> McpCallEvent {
        McpCallEvent {
            agent_id: Uuid::from_u128(2),
            tool: "list_projects",
            outcome: McpOutcome::Ok,
            reason: None,
            token_jti: Some(Uuid::from_u128(4)),
        }
    }

    async fn serve(status: u16, body: &str) -> (MockServer, HttpAudit) {
        let server = MockServer::start().await;
        for p in ["/internal/v1/audit/events", "/internal/v1/mcp/agent-calls"] {
            Mock::given(method("POST"))
                .and(path(p))
                .respond_with(ResponseTemplate::new(status).set_body_string(body))
                .mount(&server)
                .await;
        }
        let a = sink(&format!("{}/", server.uri()));
        (server, a)
    }

    fn appended() -> String {
        format!(r#"{{"id":"{ID}"}}"#)
    }

    #[tokio::test]
    async fn accepted_statuses_differ_per_caller() {
        let (_s, a) = serve(201, &appended()).await;
        assert_eq!(a.post(relay_event()).await, Ok(ID));
        assert_eq!(a.post_mcp_call(mcp_event()).await, Ok(ID));
        // 200 is an already-stored outcome for a relay event, but not an MCP call append.
        let (_s, a) = serve(200, &appended()).await;
        assert_eq!(a.post(relay_event()).await, Ok(ID));
        assert_eq!(
            a.post_mcp_call(mcp_event()).await,
            Err(AuditError::Rejected)
        );
    }

    /// An API that does not know `refused_by` still records the refusal.
    #[tokio::test]
    async fn a_refusal_is_recorded_without_its_cause_by_an_older_api() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(wiremock::matchers::body_partial_json(
                serde_json::json!({"outcome": "denied", "refused_by": "rate_limited"}),
            ))
            .respond_with(ResponseTemplate::new(400))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(201).set_body_string(appended()))
            .expect(1)
            .mount(&server)
            .await;
        let ev = RelayEvent {
            kind: EventKind::Denied(Outcome::Denied),
            version: 1,
            refused_by: Some("rate_limited"),
            ..relay_event()
        };
        let a = sink(&format!("{}/", server.uri()));
        assert_eq!(a.post(ev).await, Ok(ID));
    }

    /// So does the call a person let through.
    #[tokio::test]
    async fn an_approved_call_is_recorded_without_its_approval_by_an_older_api() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(wiremock::matchers::body_partial_json(
                serde_json::json!({"approval_id": "apv_abcdefghij1234"}),
            ))
            .respond_with(ResponseTemplate::new(400))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(201).set_body_string(appended()))
            .expect(1)
            .mount(&server)
            .await;
        let ev = RelayEvent {
            kind: EventKind::Attempt,
            version: 1,
            approval_id: Some("apv_abcdefghij1234".into()),
            ..relay_event()
        };
        let a = sink(&format!("{}/", server.uri()));
        assert_eq!(a.post(ev).await, Ok(ID));
    }

    /// `network: internal` goes on the wire only for a marked event that names a host.
    #[tokio::test]
    async fn an_internal_host_is_sent_as_network_internal() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/internal/v1/audit/events"))
            .and(wiremock::matchers::body_partial_json(
                serde_json::json!({"host": "git.corp", "network": "internal"}),
            ))
            .respond_with(ResponseTemplate::new(201).set_body_string(appended()))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(201).set_body_string(appended()))
            .mount(&server)
            .await;
        let a = sink(&format!("{}/", server.uri()));
        let ev = RelayEvent {
            kind: EventKind::Attempt,
            version: 1,
            host: Some("git.corp".to_owned()),
            internal: true,
            ..relay_event()
        };
        assert_eq!(a.post(ev.clone()).await, Ok(ID));
        // Without a host the mark is dropped rather than sent alone.
        let bare = RelayEvent { host: None, ..ev };
        assert_eq!(a.post(bare).await, Ok(ID));
        let sent: Vec<serde_json::Value> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .collect();
        assert!(sent[1].get("network").is_none());
    }

    #[tokio::test]
    async fn client_error_is_rejected_for_both() {
        let (_s, a) = serve(409, "{}").await;
        assert_eq!(a.post(relay_event()).await, Err(AuditError::Rejected));
        assert_eq!(
            a.post_mcp_call(mcp_event()).await,
            Err(AuditError::Rejected)
        );
    }

    #[tokio::test]
    async fn server_error_is_unavailable_for_both() {
        let (_s, a) = serve(503, "{}").await;
        assert_eq!(a.post(relay_event()).await, Err(AuditError::Unavailable));
        assert_eq!(
            a.post_mcp_call(mcp_event()).await,
            Err(AuditError::Unavailable)
        );
    }

    #[tokio::test]
    async fn unparsable_body_is_rejected_for_both() {
        let (_s, a) = serve(201, "not json").await;
        assert_eq!(a.post(relay_event()).await, Err(AuditError::Rejected));
        assert_eq!(
            a.post_mcp_call(mcp_event()).await,
            Err(AuditError::Rejected)
        );
    }

    #[tokio::test]
    async fn unreachable_control_plane_is_unavailable_for_both() {
        let a = sink("http://127.0.0.1:1/");
        assert_eq!(a.post(relay_event()).await, Err(AuditError::Unavailable));
        assert_eq!(
            a.post_mcp_call(mcp_event()).await,
            Err(AuditError::Unavailable)
        );
    }
}
