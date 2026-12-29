//! Relay calls a limits rule holds for a person's yes (agent data model v2, slice V6).
//!
//! When a grant's limits answer `approve`, the relay asks the control plane what to do
//! (`POST /internal/v1/gateway/relay-approvals`, the service token and the org header): `pass` lets the call
//! through (a person approved this exact call, set aside there, or calls like it for a while), `waiting` and `denied` name the approval
//! (`apv_...`) so the agent can tell its person where to look, `busy` says the agent has too many open.
//!
//! Hashes and a preview leave the gateway: the SHA-256 of the whole call ([`payload_sha256`]), of what it acts on
//! ([`target_sha256`]) and of the holding rule, the method, host and path, and what the query, the agent's headers and the body say, so the person
//! deciding sees what they let through. None of it has the relayed key in it (the gateway puts that in later), and
//! anything named or shaped like a credential is cut out here, before it leaves. A part too long to send says that it
//! was cut. Fail closed: no answer refuses the call as `approval_required`.
//!
//! A pass for one exact call is set aside when the gateway asks. If the call then fails before it is sent upstream
//! (the binding or origin refuses it, or the key can't be decrypted), the gateway gives the pass back
//! (`POST .../relay-approvals/release`), so the person needn't approve again. Once the call is sent, the pass is
//! used, whatever the upstream answers.

use std::future::Future;
use std::pin::Pin;
use std::sync::LazyLock;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use ls_mcp_server::upstream::visible;
use ls_redact::shapes::{REDACTED, Redactor};
use reqwest::header::{CONTENT_TYPE, HeaderMap};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::decrypt::ControlPlane;
use crate::session::Session;

/// The longest wait for an answer.
pub const TIMEOUT: Duration = Duration::from_secs(5);
/// Largest answer read.
const MAX_RESPONSE: usize = 4096;
const PATH: &str = "internal/v1/gateway/relay-approvals";
const RELEASE_PATH: &str = "internal/v1/gateway/relay-approvals/release";
const STATUS_PATH: &str = "internal/v1/gateway/relay-approvals/status";
/// The longest an agent waits for an answer in one request: under the minute most MCP clients give a tool call.
pub const MAX_WAIT_SECS: u64 = 50;
/// Longest host or path sent in a preview (the control plane's limit).
const MAX_PREVIEW_PART: usize = 512;
/// Longest text of a body in a preview, in bytes (the control plane's limit).
const MAX_BODY_TEXT: usize = 4096;
/// Longest query text in a preview, in bytes (the control plane's limit).
const MAX_QUERY_TEXT: usize = 2048;
/// Longest header names and values in a preview together, in bytes (the control plane's limit).
const MAX_HEADERS_TEXT: usize = 4096;
/// Most headers in a preview (the control plane's limit).
const MAX_HEADERS: usize = 64;
/// Headers that say who is calling or how to answer, never what to do. A client may write them differently each time it
/// sends the same call, so an approval doesn't cover them and the person deciding isn't shown them.
const UNCOVERED_HEADERS: [&str; 7] = [
    "accept",
    "accept-language",
    "idempotency-key",
    "traceparent",
    "tracestate",
    "user-agent",
    "x-request-id",
];
/// Headers that make some services run another method than the call's own, which the limits were checked against.
const METHOD_OVERRIDE_HEADERS: [&str; 3] = [
    "x-http-method",
    "x-http-method-override",
    "x-method-override",
];
/// Parts of a header's or query parameter's name that say its value is a credential, beside the names the redactor
/// knows.
const CREDENTIAL_NAME_PARTS: [&str; 5] = ["auth", "credential", "jwt", "session", "signature"];
/// The part of a longer body that is read for its preview.
const MAX_BODY_READ: usize = 256 * 1024;

/// A held call, as the relay saw it.
pub struct HeldCall<'a> {
    pub agent_id: Uuid,
    pub session: Session,
    pub secret_id: Uuid,
    pub rule_sha256: &'a str,
    pub method: &'a str,
    pub url: &'a url::Url,
    /// The agent's headers as they are forwarded; the key is not in them yet.
    pub headers: &'a HeaderMap,
    pub body: &'a [u8],
}

/// Something held that is not an HTTP call: a push, a connection to a database, cloud credentials.
pub struct HeldAction {
    pub agent_id: Uuid,
    pub session: Session,
    pub secret_id: Uuid,
    /// The limit that holds it ([`limit_sha256`]).
    pub rule_sha256: String,
    /// Exactly what is done ([`digest`]).
    pub payload_sha256: String,
    /// What an approval for a while covers; `None` when it can only be approved once.
    pub target_sha256: Option<String>,
    /// What the person sees, as the control plane's `CallPreview`. Nothing secret.
    pub preview: serde_json::Value,
}

/// What the control plane answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// Let through; the approval when it was for this exact call, so the pass can be given back if the call fails
    /// before it is sent.
    Pass(Option<String>),
    /// Waiting for a person; the approval's id when the control plane named one.
    Waiting(Option<String>),
    Denied(Option<String>),
    Busy,
}

pub type HeldFuture<'a> = Pin<Box<dyn Future<Output = Option<Held>> + Send + 'a>>;

/// Where held calls are asked. `None` answers refuse the call (fail closed).
pub trait ApprovalSource: Send + Sync {
    fn held<'a>(&'a self, call: HeldCall<'a>) -> HeldFuture<'a>;

    /// [`Self::held`] for something that is not an HTTP call.
    fn action(&self, action: HeldAction) -> HeldFuture<'_> {
        let _ = action;
        Box::pin(async { None })
    }

    /// Give back a one-call pass the call didn't use (it failed before it was sent). Best effort.
    fn release(
        &self,
        agent_id: Uuid,
        approval_id: String,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let _ = (agent_id, approval_id);
        Box::pin(async {})
    }

    /// Ask for access the agent does not have; `None` when nobody could be asked.
    fn ask_for_access(
        &self,
        ask: crate::access_requests::Ask,
    ) -> crate::access_requests::AskedFuture<'_> {
        let _ = ask;
        Box::pin(async { None })
    }

    /// How the agent's approval (`apv_...`) or request for access (`acr_...`) stands; `None` when nobody could be asked.
    fn status<'a>(
        &'a self,
        agent_id: Uuid,
        approval_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Option<Status>> + Send + 'a>> {
        let _ = (agent_id, approval_id);
        Box::pin(async { None })
    }

    /// The MCP server that this approved request for access opened to the agent, by its name in the server's address.
    fn opened_server<'a>(
        &'a self,
        agent_id: Uuid,
        request_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Option<String>> + Send + 'a>> {
        let _ = (agent_id, request_id);
        Box::pin(async { None })
    }
}

/// How an approval stands for the agent that asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Waiting,
    Approved,
    Denied,
    /// It lets nothing through: not answered in time, used, or ended.
    Expired,
    /// No approval of this agent has that id.
    Unknown,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Unknown => "unknown",
        }
    }
}

/// How the approval stands, waiting up to `wait` (at most [`MAX_WAIT_SECS`]) while nobody has decided. Asks again
/// after 2 s, then less often. An answer that cannot be read again ends the wait with the last one.
pub async fn wait_for(
    source: &dyn ApprovalSource,
    agent_id: Uuid,
    approval_id: &str,
    wait: Duration,
) -> Option<Status> {
    if approval_ref(Some(approval_id.to_owned())).is_none()
        && !crate::access_requests::is_request_id(approval_id)
    {
        return Some(Status::Unknown);
    }
    let end = tokio::time::Instant::now() + wait.min(Duration::from_secs(MAX_WAIT_SECS));
    let mut pause = Duration::from_secs(2);
    let mut status = source.status(agent_id, approval_id).await?;
    while status == Status::Waiting {
        let left = end.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            break;
        }
        tokio::time::sleep(pause.min(left)).await;
        pause = (pause * 3 / 2).min(Duration::from_secs(5));
        match source.status(agent_id, approval_id).await {
            Some(s) => status = s,
            None => break,
        }
    }
    Some(status)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitQuery {
    /// Seconds to wait for an answer, at most [`MAX_WAIT_SECS`].
    #[serde(default)]
    wait: u64,
}

/// `GET /v1/approvals/{apv}?wait=50`: how a held call of the calling agent stands.
pub async fn route(
    State(state): State<crate::app::AppState>,
    axum::extract::Path(approval_id): axum::extract::Path<String>,
    query: Result<axum::extract::Query<WaitQuery>, axum::extract::rejection::QueryRejection>,
    headers: HeaderMap,
) -> Response {
    use crate::relay::{auth_refused, error, error_slug_only};
    let request_id = Uuid::new_v4().to_string();
    let Some(relay) = state.relay() else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable", &request_id);
    };
    let agent = match relay.auth().authenticate(&headers).await {
        Ok(a) => a,
        Err(e) => {
            tracing::info!(reason = e.as_str(), "agent token refused");
            return auth_refused(e, &request_id);
        }
    };
    let Ok(axum::extract::Query(q)) = query else {
        return error(StatusCode::BAD_REQUEST, "bad_request", &request_id);
    };
    let status = match relay.approvals() {
        Some(source) => {
            wait_for(
                source.as_ref(),
                agent.agent_id,
                &approval_id,
                Duration::from_secs(q.wait),
            )
            .await
        }
        None => None,
    };
    let mut r = match status {
        None => return error(StatusCode::BAD_GATEWAY, "approval_unavailable", &request_id),
        Some(Status::Unknown) => {
            return error_slug_only(StatusCode::NOT_FOUND, "not_found", &request_id);
        }
        Some(s) => axum::Json(serde_json::json!({ "status": s.as_str() })).into_response(),
    };
    if let Ok(v) = request_id.parse() {
        r.headers_mut().insert("x-request-id", v);
    }
    r
}

/// A one-call pass the relay holds until it sends the call: dropped before then, it gives the pass back.
pub struct PassGuard {
    armed: Option<(std::sync::Arc<dyn ApprovalSource>, Uuid, String)>,
}

impl PassGuard {
    pub fn none() -> Self {
        Self { armed: None }
    }

    pub fn new(
        source: std::sync::Arc<dyn ApprovalSource>,
        agent_id: Uuid,
        approval_id: Option<String>,
    ) -> Self {
        Self {
            armed: approval_id.map(|id| (source, agent_id, id)),
        }
    }

    /// The call is being sent: the pass is used.
    pub fn used(&mut self) {
        self.armed = None;
    }
}

impl Drop for PassGuard {
    fn drop(&mut self) {
        if let Some((source, agent, id)) = self.armed.take()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            rt.spawn(async move { source.release(agent, id).await });
        }
    }
}

/// Why something held was not let through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub slug: &'static str,
    pub approval_id: Option<String>,
    /// The console page where a person decides it.
    pub approval_url: Option<String>,
}

impl Refused {
    pub fn status(&self) -> StatusCode {
        match self.slug {
            "approvals_busy" => StatusCode::TOO_MANY_REQUESTS,
            _ => StatusCode::FORBIDDEN,
        }
    }

    /// What to tell the person at the agent, for a client that shows them one line: `what` is `This push`.
    pub fn line(&self, what: &str, again: &str) -> String {
        match (self.slug, &self.approval_url) {
            ("approval_required", Some(url)) => {
                format!("{what} waits for a person's approval: {url} . {again}")
            }
            ("approval_required", None) => {
                format!("{what} waits for a person's approval in the Locksmith console. {again}")
            }
            ("approval_denied", _) => format!("A person denied it. {what} was not let through."),
            ("approvals_busy", _) => format!(
                "{what} needs a person's approval, and this agent already has too many waiting."
            ),
            _ => format!(
                "{what} needs a person's approval, and nobody can be asked for it right now."
            ),
        }
    }
}

/// Ask a person about `action`. Let through: the approval's id, and the guard that gives a one-time pass back unless
/// it is used. Fail closed: with nobody to ask, it is refused.
pub async fn ask(
    relay: &crate::relay::Relay,
    action: HeldAction,
) -> Result<(Option<String>, PassGuard), Refused> {
    let agent_id = action.agent_id;
    let answer = match relay.approvals() {
        Some(source) => source.action(action).await.map(|held| (held, source)),
        None => None,
    };
    let (slug, approval_id) = match answer {
        Some((Held::Pass(id), source)) => {
            tracing::info!(agent_id = %agent_id, "held by the agent's limits, let through by a person's approval");
            return Ok((id.clone(), PassGuard::new(source.clone(), agent_id, id)));
        }
        Some((Held::Waiting(id), _)) => ("approval_required", id),
        Some((Held::Denied(id), _)) => ("approval_denied", id),
        Some((Held::Busy, _)) => ("approvals_busy", None),
        None => ("approval_unavailable", None),
    };
    tracing::info!(agent_id = %agent_id, reason = slug, "held by the agent's limits");
    Err(Refused {
        slug,
        approval_url: approval_id
            .as_deref()
            .filter(|_| slug == "approval_required")
            .and_then(|id| relay.approval_link(id)),
        approval_id,
    })
}

/// A text the agent chose, as a person sees it: credentials cut out, no invisible characters, one line, and no longer
/// than the control plane takes for a name.
pub fn shown_name(text: &str) -> String {
    const MAX: usize = 255;
    let shown = visible(&REDACT.scrub(text)).replace(['\r', '\n', '\t'], " ");
    if shown.len() <= MAX {
        return shown;
    }
    format!("{}…", cut(&shown, MAX - '…'.len_utf8()))
}

#[derive(Serialize)]
struct Preview<'a> {
    method: &'a str,
    host: &'a str,
    path: String,
    /// The host or path is only its start.
    #[serde(skip_serializing_if = "is_false")]
    truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    query: Option<QueryPreview>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    headers: Vec<HeaderPreview>,
    /// There are more headers than these.
    #[serde(skip_serializing_if = "is_false")]
    headers_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<BodyPreview>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// What a person sees of a held call's query: a `name=value` line for each parameter.
#[derive(Debug, PartialEq, Eq, Serialize)]
struct QueryPreview {
    text: String,
    truncated: bool,
    redacted: bool,
}

/// One of the agent's headers as a person sees it.
#[derive(Debug, PartialEq, Eq, Serialize)]
struct HeaderPreview {
    name: String,
    text: String,
    /// The value is only its start.
    #[serde(skip_serializing_if = "is_false")]
    truncated: bool,
}

impl<'a> Preview<'a> {
    fn of(call: &HeldCall<'a>) -> Self {
        let host = call.url.host_str().unwrap_or("");
        let path = REDACT.scrub(call.url.path());
        let (headers, headers_truncated) = headers_preview(call.headers);
        let content_type = call.headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok());
        Self {
            method: call.method,
            host: cut(host, MAX_PREVIEW_PART),
            path: cut(&path, MAX_PREVIEW_PART).to_owned(),
            truncated: host.len() > MAX_PREVIEW_PART || path.len() > MAX_PREVIEW_PART,
            query: call.url.query().and_then(query_preview),
            headers,
            headers_truncated,
            body: body_preview(content_type, call.body),
        }
    }
}

/// The first header of a call that asks the service to run another method than the call's own. An underscore counts as
/// a hyphen: many servers read both as the same header.
pub fn method_override(headers: &HeaderMap) -> Option<&'static str> {
    METHOD_OVERRIDE_HEADERS.into_iter().find(|name| {
        headers
            .keys()
            .any(|n| n.as_str().replace('_', "-") == *name)
    })
}

/// Whether the name of a header or query parameter says that its value is a credential. `author` is not `auth`.
fn names_credential(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    CREDENTIAL_NAME_PARTS.iter().any(|part| {
        name.match_indices(part).any(|(at, _)| {
            let from = &name[at..];
            !from.starts_with("author") || from.starts_with("authori")
        })
    })
}

/// The headers an approval covers: every one the gateway forwards but [`UNCOVERED_HEADERS`], by name; those of one
/// name in the order they are sent.
fn covered_headers(headers: &HeaderMap) -> Vec<(&str, &[u8])> {
    let mut covered: Vec<(&str, &[u8])> = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_bytes()))
        .filter(|(name, _)| !UNCOVERED_HEADERS.contains(name))
        .collect();
    covered.sort_by_key(|(name, _)| *name);
    covered
}

/// The covered headers with their credentials cut out, and whether some were left out for their length.
fn headers_preview(headers: &HeaderMap) -> (Vec<HeaderPreview>, bool) {
    let mut left = MAX_HEADERS_TEXT;
    let mut shown = Vec::new();
    for (name, value) in covered_headers(headers) {
        if shown.len() == MAX_HEADERS || name.len() >= left {
            return (shown, true);
        }
        left -= name.len();
        let value = if REDACT.is_denied_name(name) || names_credential(name) {
            REDACTED.to_owned()
        } else {
            visible(&REDACT.scrub(&String::from_utf8_lossy(value)))
        };
        let text = cut(&value, left);
        left -= text.len();
        shown.push(HeaderPreview {
            name: name.to_owned(),
            truncated: text.len() < value.len(),
            text: text.to_owned(),
        });
    }
    (shown, false)
}

fn query_preview(query: &str) -> Option<QueryPreview> {
    if query.is_empty() {
        return None;
    }
    let shown = visible(&pairs_text(query, |name| {
        REDACT.is_denied_query_name(name) || names_credential(name)
    }));
    let text = cut(&shown, MAX_QUERY_TEXT);
    Some(QueryPreview {
        truncated: text.len() < shown.len(),
        redacted: text.contains(REDACTED),
        text: text.to_owned(),
    })
}

/// Form-encoded pairs, one `name=value` a line and one given twice shown twice. A name `denied` picks loses its value.
fn pairs_text(encoded: &str, denied: impl Fn(&str) -> bool) -> String {
    let lines: Vec<String> = url::form_urlencoded::parse(encoded.as_bytes())
        .map(|(name, value)| {
            let shown = if denied(&name) {
                REDACTED.into()
            } else {
                REDACT.scrub(&value)
            };
            // A value over several lines must not read as another pair.
            format!("{}={}", REDACT.scrub(&name), shown).replace(['\r', '\n'], " ")
        })
        .collect();
    lines.join("\n")
}

/// What a person sees of a held call's body.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct BodyPreview {
    /// The body as text, credentials cut out; absent when it is not text.
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    /// The whole body's size in bytes.
    bytes: u64,
    /// The text is only the start of the body.
    truncated: bool,
    /// Something was cut out of the text.
    redacted: bool,
}

/// Emails and addresses stay: whom a call is about is what the person decides on.
static REDACT: LazyLock<Redactor> =
    LazyLock::new(|| Redactor::from_env().0.with_personal_data(true));

/// What `body` says, for the person deciding. A JSON or form body is read by field, so a field named for a credential
/// loses its whole value; any other text is scanned for credentials by their form. A body that is not text, a
/// multipart one (it holds files) or an XML one (a credential in it has no form to know it by) gives its size only.
pub fn body_preview(content_type: Option<&str>, body: &[u8]) -> Option<BodyPreview> {
    if body.is_empty() {
        return None;
    }
    let kind = content_type
        .and_then(|c| c.split(';').next())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let read = body.get(..MAX_BODY_READ).unwrap_or(body);
    let text = if kind.starts_with("multipart/") {
        None
    } else {
        text_of(read, read.len() < body.len())
            .filter(|t| !is_xml(&kind, t))
            .map(|t| readable(&kind, t))
    };
    let shown = text.map(|t| {
        let end = t.floor_char_boundary(MAX_BODY_TEXT);
        let cut = end < t.len();
        let mut t = t;
        t.truncate(end);
        (t, cut)
    });
    Some(BodyPreview {
        bytes: body.len() as u64,
        truncated: shown.as_ref().is_some_and(|(_, cut)| *cut) || read.len() < body.len(),
        redacted: shown.as_ref().is_some_and(|(t, _)| t.contains(REDACTED)),
        text: shown.map(|(t, _)| t),
    })
}

fn is_xml(kind: &str, text: &str) -> bool {
    kind.contains("xml")
        || text
            .trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
            .starts_with('<')
}

/// `bytes` as text without control characters, or nothing. When `cut`, a character split at the end is left out.
fn text_of(bytes: &[u8], cut: bool) -> Option<&str> {
    let text = match std::str::from_utf8(bytes) {
        Ok(t) => t,
        Err(e) if cut && e.error_len().is_none() => {
            std::str::from_utf8(&bytes[..e.valid_up_to()]).ok()?
        }
        Err(_) => return None,
    };
    let odd = |c: char| c.is_control() && !matches!(c, '\n' | '\r' | '\t');
    (!text.contains(odd)).then_some(text)
}

fn readable(kind: &str, text: &str) -> String {
    let shown = if let Some(json) = serde_json::from_str(text)
        .ok()
        .and_then(|r| shown_json(r, 0))
    {
        serde_json::to_string_pretty(&json).unwrap_or_default()
    } else if kind == "application/x-www-form-urlencoded" {
        pairs_text(text, |name| REDACT.is_denied_name(name))
    } else {
        REDACT.scrub(text).into_owned()
    };
    visible(&shown)
}

/// Deepest JSON read by field; a deeper body is shown as plain text, scanned for credentials.
const MAX_JSON_DEPTH: usize = 32;

/// A JSON body as it is shown: every field in its order, one given twice shown twice (which of the two the service
/// reads is its choice), and numbers digit for digit.
enum Shown<'a> {
    Object(Vec<(String, Shown<'a>)>),
    Array(Vec<Shown<'a>>),
    Text(String),
    Other(&'a RawValue),
}

impl Serialize for Shown<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Object(fields) => s.collect_map(fields.iter().map(|(name, value)| (name, value))),
            Self::Array(items) => s.collect_seq(items),
            Self::Text(t) => s.serialize_str(t),
            Self::Other(raw) => raw.serialize(s),
        }
    }
}

/// The fields of an object, in order and with their repeats.
struct Fields<'a>(Vec<(String, &'a RawValue)>);

impl<'de> Deserialize<'de> for Fields<'de> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Read;
        impl<'de> serde::de::Visitor<'de> for Read {
            type Value = Fields<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut fields = Vec::new();
                while let Some(field) = map.next_entry()? {
                    fields.push(field);
                }
                Ok(Fields(fields))
            }
        }
        d.deserialize_map(Read)
    }
}

fn shown_json(raw: &RawValue, depth: usize) -> Option<Shown<'_>> {
    if depth > MAX_JSON_DEPTH {
        return None;
    }
    let json = raw.get();
    Some(match json.as_bytes().first()? {
        b'{' => {
            let Fields(fields) = serde_json::from_str(json).ok()?;
            let shown = fields.into_iter().map(|(name, value)| {
                // `null` and `true` say nothing secret, and a person may need them (`"private": true`).
                let plain = matches!(value.get(), "null" | "true" | "false");
                let value = if !plain && REDACT.is_denied_name(&name) {
                    Shown::Text(REDACTED.into())
                } else {
                    shown_json(value, depth + 1)?
                };
                // A credential can be a name too (`{"<token>": {...}}`).
                Some((REDACT.scrub(&name).into_owned(), value))
            });
            Shown::Object(shown.collect::<Option<_>>()?)
        }
        b'[' => {
            let items: Vec<&RawValue> = serde_json::from_str(json).ok()?;
            let shown = items.into_iter().map(|v| shown_json(v, depth + 1));
            Shown::Array(shown.collect::<Option<_>>()?)
        }
        b'"' => {
            let text: String = serde_json::from_str(json).ok()?;
            Shown::Text(REDACT.scrub(&text).into_owned())
        }
        _ => Shown::Other(raw),
    })
}

#[derive(Serialize)]
struct Request<'a, P> {
    agent_id: Uuid,
    #[serde(flatten)]
    session: Session,
    secret_id: Uuid,
    rule_sha256: &'a str,
    payload_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_sha256: Option<String>,
    preview: P,
}

#[derive(Serialize)]
struct Release {
    agent_id: Uuid,
    approval_id: String,
}

#[derive(Deserialize)]
struct Reply {
    outcome: String,
    #[serde(default)]
    approval_id: Option<String>,
}

/// Starts what is hashed, so a hash of these parts is never one of another version's.
const PAYLOAD_VERSION: &[u8] = b"locksmith.relay-call.v2";

/// Starts a target's hash.
const TARGET_VERSION: &[u8] = b"locksmith.relay-target.v1";

/// Hashes `bytes` with its length in front, so the parts of two hashes never run together alike.
fn part(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u64).to_be_bytes());
    h.update(bytes);
}

/// SHA-256 of `parts`, each with its length in front, after a `version` that keeps one kind's hashes from another's.
pub fn digest<'a>(version: &[u8], parts: impl IntoIterator<Item = &'a [u8]>) -> String {
    let mut h = Sha256::new();
    part(&mut h, version);
    for p in parts {
        part(&mut h, p);
    }
    hex(h)
}

/// The hash of a limit that is not a rule on HTTP calls: `git` that says `approve_push`.
pub fn limit_sha256(kind: &str, says: impl Serialize) -> String {
    let text = serde_json::json!({ kind: says }).to_string();
    hex(Sha256::new_with_prefix(text))
}

fn hex(h: Sha256) -> String {
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 of what a call acts on: its method, origin and path as sent. An approval for a while covers the calls with
/// this hash, whatever their query, headers and body.
pub fn target_sha256(method: &str, url: &url::Url) -> String {
    let mut h = Sha256::new();
    part(&mut h, TARGET_VERSION);
    part(&mut h, method.as_bytes());
    part(&mut h, url.origin().ascii_serialization().as_bytes());
    part(&mut h, url.path().as_bytes());
    hex(h)
}

/// SHA-256 of the call: method, URL, the headers an approval covers ([`covered_headers`]) and body, each
/// length-prefixed and the headers counted, so no two calls share a hash.
pub fn payload_sha256(method: &str, url: &url::Url, headers: &HeaderMap, body: &[u8]) -> String {
    let mut h = Sha256::new();
    part(&mut h, PAYLOAD_VERSION);
    part(&mut h, method.as_bytes());
    part(&mut h, url.as_str().as_bytes());
    let covered = covered_headers(headers);
    h.update((covered.len() as u64).to_be_bytes());
    for (name, value) in covered {
        part(&mut h, name.as_bytes());
        part(&mut h, value);
    }
    part(&mut h, body);
    hex(h)
}

/// An approval id as the control plane writes it (`apv_` and 14 letters or digits), else nothing: only that goes
/// back to the agent.
fn approval_ref(id: Option<String>) -> Option<String> {
    id.filter(|id| {
        id.len() == 18
            && id.starts_with("apv_")
            && id[4..].bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

/// The start of `s`, at most `max` bytes, cut on a character.
fn cut(s: &str, max: usize) -> &str {
    &s[..s.floor_char_boundary(max)]
}

impl ControlPlane {
    /// Ask about something held; `body` is a [`Request`].
    async fn ask_held(&self, body: Vec<u8>) -> Option<Held> {
        let asked = self.internal_post_json(PATH, body, MAX_RESPONSE);
        let (status, resp) = match tokio::time::timeout(TIMEOUT, asked).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(e)) => {
                tracing::warn!(error = ?e, "held relay call could not be asked");
                return None;
            }
            Err(_) => {
                tracing::warn!("held relay call timed out");
                return None;
            }
        };
        if status != 200 {
            tracing::warn!(status, "held relay call refused");
            return None;
        }
        let reply: Reply = serde_json::from_slice(&resp).ok()?;
        Some(match reply.outcome.as_str() {
            "pass" => Held::Pass(approval_ref(reply.approval_id)),
            "waiting" => Held::Waiting(approval_ref(reply.approval_id)),
            "denied" => Held::Denied(approval_ref(reply.approval_id)),
            "busy" => Held::Busy,
            _ => return None,
        })
    }
}

impl ApprovalSource for ControlPlane {
    fn action(&self, action: HeldAction) -> HeldFuture<'_> {
        Box::pin(async move {
            let body = serde_json::to_vec(&Request {
                agent_id: action.agent_id,
                session: action.session,
                secret_id: action.secret_id,
                rule_sha256: &action.rule_sha256,
                payload_sha256: action.payload_sha256,
                target_sha256: action.target_sha256,
                preview: action.preview,
            })
            .ok()?;
            self.ask_held(body).await
        })
    }

    fn held<'a>(&'a self, call: HeldCall<'a>) -> HeldFuture<'a> {
        Box::pin(async move {
            let body = serde_json::to_vec(&Request {
                agent_id: call.agent_id,
                session: call.session,
                secret_id: call.secret_id,
                rule_sha256: call.rule_sha256,
                payload_sha256: payload_sha256(call.method, call.url, call.headers, call.body),
                target_sha256: Some(target_sha256(call.method, call.url)),
                preview: Preview::of(&call),
            })
            .ok()?;
            self.ask_held(body).await
        })
    }

    fn release(
        &self,
        agent_id: Uuid,
        approval_id: String,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let Ok(body) = serde_json::to_vec(&Release {
                agent_id,
                approval_id,
            }) else {
                return;
            };
            let asked = self.internal_post_json(RELEASE_PATH, body, MAX_RESPONSE);
            match tokio::time::timeout(TIMEOUT, asked).await {
                Ok(Ok((204 | 200, _))) => {}
                Ok(Ok((status, _))) => {
                    tracing::warn!(status, "an unused approval pass was not given back")
                }
                Ok(Err(e)) => {
                    tracing::warn!(error = ?e, "an unused approval pass could not be given back")
                }
                Err(_) => tracing::warn!("giving back an unused approval pass timed out"),
            }
        })
    }

    fn ask_for_access(
        &self,
        ask: crate::access_requests::Ask,
    ) -> crate::access_requests::AskedFuture<'_> {
        Box::pin(self.ask_for_access(ask))
    }

    fn status<'a>(
        &'a self,
        agent_id: Uuid,
        approval_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Option<Status>> + Send + 'a>> {
        Box::pin(async move { Some(self.stands(agent_id, approval_id).await?.0) })
    }

    fn opened_server<'a>(
        &'a self,
        agent_id: Uuid,
        request_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Option<String>> + Send + 'a>> {
        Box::pin(async move { self.stands(agent_id, request_id).await?.1 })
    }
}

impl ControlPlane {
    /// How an approval or a request for access of the agent stands, and the MCP server that the request opened.
    async fn stands(&self, agent_id: Uuid, id: &str) -> Option<(Status, Option<String>)> {
        #[derive(Deserialize)]
        struct Stands {
            state: String,
            mcp_server: Option<String>,
        }
        let body = serde_json::to_vec(&serde_json::json!({
            "agent_id": agent_id,
            "approval_id": id,
        }))
        .ok()?;
        let asked = self.internal_post_json(STATUS_PATH, body, MAX_RESPONSE);
        let (status, resp) = match tokio::time::timeout(TIMEOUT, asked).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(e)) => {
                tracing::warn!(error = ?e, "an approval's state could not be read");
                return None;
            }
            Err(_) => {
                tracing::warn!("reading an approval's state timed out");
                return None;
            }
        };
        match status {
            200 => {
                let stands: Stands = serde_json::from_slice(&resp).ok()?;
                let status = match stands.state.as_str() {
                    "waiting" => Status::Waiting,
                    "approved" => Status::Approved,
                    "denied" => Status::Denied,
                    "expired" => Status::Expired,
                    _ => return None,
                };
                // It goes into an address the agent is told, so only what an address holds.
                let slug = |s: &String| {
                    (1..=32).contains(&s.len())
                        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                };
                Some((status, stands.mcp_server.filter(slug)))
            }
            404 => Some((Status::Unknown, None)),
            _ => {
                tracing::warn!(status, "reading an approval's state was refused");
                None
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod testkit {
    use std::sync::Mutex;

    use super::*;

    /// The approval every answer of [`StubApprovals`] is about.
    pub const APPROVAL: &str = "apv_abcdefghij1234";

    /// Gives every held action the answer that is set, and remembers what it was asked.
    #[derive(Default)]
    pub struct StubApprovals {
        pub answer: Mutex<Option<Held>>,
        pub status: Mutex<Option<Status>>,
        pub asked: Mutex<Vec<HeldAction>>,
        pub released: Mutex<Vec<String>>,
    }

    impl StubApprovals {
        pub fn answers(&self, held: fn(Option<String>) -> Held) {
            *self.answer.lock().unwrap() = Some(held(Some(APPROVAL.into())));
        }

        /// The previews of what was asked, in order.
        pub fn previews(&self) -> Vec<serde_json::Value> {
            let asked = self.asked.lock().unwrap();
            asked.iter().map(|a| a.preview.clone()).collect()
        }
    }

    impl ApprovalSource for StubApprovals {
        fn held<'a>(&'a self, _call: HeldCall<'a>) -> HeldFuture<'a> {
            Box::pin(async { None })
        }

        fn action(&self, action: HeldAction) -> HeldFuture<'_> {
            self.asked.lock().unwrap().push(action);
            let answer = self.answer.lock().unwrap().clone();
            Box::pin(async move { answer })
        }

        fn release(
            &self,
            _agent_id: Uuid,
            approval_id: String,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            self.released.lock().unwrap().push(approval_id);
            Box::pin(async {})
        }

        fn status<'a>(
            &'a self,
            _agent_id: Uuid,
            _approval_id: &'a str,
        ) -> Pin<Box<dyn Future<Output = Option<Status>> + Send + 'a>> {
            let status = *self.status.lock().unwrap();
            Box::pin(async move { status })
        }
    }

    /// A console at `https://console.test`, for the links.
    pub fn console() -> std::sync::Arc<crate::mcp_upstream::elicit::Elicitation> {
        use crate::mcp_upstream::elicit::{Elicitation, Sealer};
        std::sync::Arc::new(Elicitation::new(
            Sealer::ephemeral(),
            Some("https://console.test/".parse().unwrap()),
        ))
    }

    /// Limits that say this of each kind of access and allow every HTTP call.
    pub fn limits(git: &str, databases: &str, cloud: &str) -> ls_agent_token::limits::Limits {
        serde_json::from_value(serde_json::json!({"v": 2, "rules": [], "git": git,
            "databases": databases, "cloud": cloud, "mcp": "rules"}))
        .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (name, value) in pairs {
            h.append(*name, value.parse().unwrap());
        }
        h
    }

    fn preview(url: &str, h: &HeaderMap) -> serde_json::Value {
        let url = url::Url::parse(url).unwrap();
        serde_json::to_value(Preview::of(&HeldCall {
            agent_id: Uuid::nil(),
            session: Session::default(),
            secret_id: Uuid::nil(),
            rule_sha256: "",
            method: "DELETE",
            url: &url,
            headers: h,
            body: b"",
        }))
        .unwrap()
    }

    #[test]
    fn a_call_is_known_by_its_method_url_headers_and_body() {
        let u = url::Url::parse("https://api.example.com/v1/x?a=1").unwrap();
        let sent = [("content-type", "application/json"), ("x-account", "a1")];
        let h = headers(&sent);
        let a = payload_sha256("POST", &u, &h, b"{}");
        assert_eq!(a.len(), 64);
        assert_ne!(a, payload_sha256("PUT", &u, &h, b"{}"));
        assert_ne!(a, payload_sha256("POST", &u, &h, b"{ }"));
        let other = url::Url::parse("https://api.example.com/v1/x?a=2").unwrap();
        assert_ne!(a, payload_sha256("POST", &other, &h, b"{}"));
        // The same headers in another order are the same call; what only names the client may change.
        let same = headers(&[
            ("user-agent", "agent/2"),
            ("x-account", "a1"),
            ("idempotency-key", "7"),
            ("content-type", "application/json"),
        ]);
        assert_eq!(a, payload_sha256("POST", &u, &same, b"{}"));
        // One changed, added, repeated or left out is another call, and so are two values swapped.
        for other in [
            &[sent[0], ("x-account", "a2")][..],
            &[sent[0], sent[1], ("x-dry-run", "false")],
            &[sent[0], sent[1], sent[1]],
            &[sent[0]],
        ] {
            assert_ne!(a, payload_sha256("POST", &u, &headers(other), b"{}"));
        }
        let [ab, ba] = [["a", "b"], ["b", "a"]].map(|v| headers(&[("x-t", v[0]), ("x-t", v[1])]));
        assert_ne!(
            payload_sha256("GET", &u, &ab, b""),
            payload_sha256("GET", &u, &ba, b"")
        );
    }

    #[test]
    fn a_target_is_the_method_origin_and_path() {
        let of = |method: &str, url: &str| target_sha256(method, &url::Url::parse(url).unwrap());
        let a = of("POST", "https://api.example.com/v1/x?a=1");
        assert_eq!(a, of("POST", "https://api.example.com/v1/x?a=2"));
        for (method, url) in [
            ("PUT", "https://api.example.com/v1/x"),
            ("POST", "https://api.example.com/v1/x/y"),
            ("POST", "https://api.example.com:8443/v1/x"),
            ("POST", "https://other.example.com/v1/x"),
        ] {
            assert_ne!(a, of(method, url), "{method} {url}");
        }
    }

    #[test]
    fn the_query_and_headers_are_shown_without_their_credentials() {
        let key = format!("sk_live_{}", "a1".repeat(12));
        let h = headers(&[
            ("x-account", "acct_12"),
            ("cookie", "sid=canary-cookie"),
            ("x-api-key", "canary-key"),
            ("x-auth", "canary-auth"),
            ("x-note", &format!("use {key}")),
            ("user-agent", "agent/2"),
        ]);
        let url = format!(
            "https://api.example.com/hooks/{key}?all=true&all=false&sig=canary-sig&api_key=canary-q&to=a%E2%80%AEb&n=1%0Ax=2"
        );
        let p = preview(&url, &h);
        assert_eq!(
            p["query"]["text"],
            "all=true\nall=false\nsig=[REDACTED]\napi_key=[REDACTED]\nto=a\\u{202e}b\nn=1 x=2"
        );
        assert_eq!(p["query"]["redacted"], true);
        assert_eq!(p["path"], "/hooks/[REDACTED]");
        assert_eq!(
            p["headers"],
            serde_json::json!([
                {"name": "cookie", "text": "[REDACTED]"},
                {"name": "x-account", "text": "acct_12"},
                {"name": "x-api-key", "text": "[REDACTED]"},
                {"name": "x-auth", "text": "[REDACTED]"},
                {"name": "x-note", "text": "use [REDACTED]"},
            ])
        );
        let all = p.to_string();
        assert!(
            !all.contains("canary") && !all.contains("sk_live_"),
            "{all}"
        );
        // Nothing to say is not said.
        let p = preview("https://api.example.com/x", &HeaderMap::new());
        for absent in ["query", "headers", "truncated", "headers_truncated", "body"] {
            assert!(p.get(absent).is_none(), "{absent}");
        }
    }

    #[test]
    fn what_is_too_long_to_show_says_that_it_was_cut() {
        let long = "a".repeat(MAX_HEADERS_TEXT);
        let url = format!("https://api.example.com/{long}?q={long}");
        let p = preview(
            &url,
            &headers(&[("x-a", "1"), ("x-b", &long), ("x-c", "2")]),
        );
        assert_eq!(p["path"].as_str().unwrap().len(), MAX_PREVIEW_PART);
        assert_eq!(p["truncated"], true);
        assert_eq!(p["query"]["truncated"], true);
        assert_eq!(p["query"]["text"].as_str().unwrap().len(), MAX_QUERY_TEXT);
        assert_eq!(p["headers"][1]["truncated"], true);
        assert_eq!(p["headers"].as_array().unwrap().len(), 2);
        assert_eq!(p["headers_truncated"], true);
        let mut many = HeaderMap::new();
        for _ in 0..=MAX_HEADERS {
            many.append("x-a", "1".parse().unwrap());
        }
        let p = preview("https://api.example.com/", &many);
        assert_eq!(p["headers"].as_array().unwrap().len(), MAX_HEADERS);
        assert_eq!(p["headers_truncated"], true);
    }

    const JSON: Option<&str> = Some("application/json; charset=utf-8");

    /// Only an answer the control plane gave counts: a state this gateway does not know is not one.
    #[tokio::test]
    async fn the_control_plane_says_how_an_approval_stands() {
        use wiremock::matchers::{body_partial_json, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let agent = Uuid::now_v7();
        for (code, body, want) in [
            (200, r#"{"state":"waiting"}"#, Some(Status::Waiting)),
            (200, r#"{"state":"approved"}"#, Some(Status::Approved)),
            (200, r#"{"state":"denied"}"#, Some(Status::Denied)),
            (200, r#"{"state":"expired"}"#, Some(Status::Expired)),
            (200, r#"{"state":"later"}"#, None),
            (200, "approved", None),
            (404, "{}", Some(Status::Unknown)),
            (500, r#"{"state":"approved"}"#, None),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path(format!("/{STATUS_PATH}")))
                .and(body_partial_json(
                    serde_json::json!({"agent_id": agent, "approval_id": "apv_abcdefghij1234"}),
                ))
                .respond_with(ResponseTemplate::new(code).set_body_string(body))
                .expect(1)
                .mount(&server)
                .await;
            let base = format!("{}/", server.uri()).parse().unwrap();
            let cp = ControlPlane::new(base, Uuid::from_u128(1), "t".to_owned().into()).unwrap();
            let got = cp.status(agent, "apv_abcdefghij1234").await;
            assert_eq!(got, want, "{code} {body}");
        }
    }

    /// The server's name goes into an address, so anything else is as good as none.
    #[tokio::test]
    async fn the_control_plane_says_which_server_a_request_opened() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let long = "a".repeat(33);
        for (body, want) in [
            (serde_json::json!({"state": "approved"}), None),
            (
                serde_json::json!({"state": "approved", "mcp_server": "linear-2"}),
                Some("linear-2"),
            ),
            (
                serde_json::json!({"state": "approved", "mcp_server": "../x"}),
                None,
            ),
            (
                serde_json::json!({"state": "approved", "mcp_server": long}),
                None,
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&body))
                .mount(&server)
                .await;
            let base = format!("{}/", server.uri()).parse().unwrap();
            let cp = ControlPlane::new(base, Uuid::from_u128(1), "t".to_owned().into()).unwrap();
            let opened = cp.opened_server(Uuid::nil(), "acr_abcdefghij1234").await;
            assert_eq!(opened.as_deref(), want, "{body}");
        }
    }

    /// Answers from a list, then the last one again.
    struct Answers(std::sync::Mutex<Vec<Option<Status>>>);

    impl ApprovalSource for Answers {
        fn held<'a>(&'a self, _call: HeldCall<'a>) -> HeldFuture<'a> {
            Box::pin(async { None })
        }

        fn status<'a>(
            &'a self,
            _agent_id: Uuid,
            _approval_id: &'a str,
        ) -> Pin<Box<dyn Future<Output = Option<Status>> + Send + 'a>> {
            let mut left = self.0.lock().unwrap();
            let next = if left.len() > 1 {
                left.remove(0)
            } else {
                left[0]
            };
            Box::pin(async move { next })
        }
    }

    async fn waited(answers: &[Option<Status>], id: &str, secs: u64) -> (Option<Status>, u64) {
        let from = tokio::time::Instant::now();
        let source = Answers(std::sync::Mutex::new(answers.to_vec()));
        let s = wait_for(&source, Uuid::now_v7(), id, Duration::from_secs(secs)).await;
        (s, from.elapsed().as_secs())
    }

    #[tokio::test(start_paused = true)]
    async fn an_agent_waits_for_an_answer_and_no_longer_than_the_limit() {
        const ID: &str = "apv_abcdefghij1234";
        const W: Option<Status> = Some(Status::Waiting);
        const YES: Option<Status> = Some(Status::Approved);
        assert_eq!(waited(&[W, YES], ID, 0).await, (W, 0));
        assert_eq!(waited(&[W, W, YES], ID, 50).await, (YES, 5));
        assert_eq!(waited(&[W], ID, 7).await, (W, 7));
        assert_eq!(waited(&[W], ID, 9999).await, (W, MAX_WAIT_SECS));
        // An answer that can't be read: nothing known at first, the last known answer later.
        assert_eq!(waited(&[None], ID, 50).await, (None, 0));
        assert_eq!(waited(&[W, None], ID, 50).await, (W, 2));
        // What is not an approval's id is never asked.
        assert_eq!(
            waited(&[YES], "apv_1/../x", 50).await,
            (Some(Status::Unknown), 0)
        );
    }

    #[test]
    fn a_query_parameter_named_for_a_credential_loses_its_value() {
        let shown = |query: &str| query_preview(query).unwrap().text;
        for name in [
            "X-Goog-Signature",
            "oauth_signature",
            "session_id",
            "client_credential",
            "authorization",
        ] {
            assert_eq!(
                shown(&format!("{name}=plain")),
                format!("{name}={REDACTED}")
            );
        }
        assert_eq!(shown("author=dana&page=2"), "author=dana\npage=2");
    }

    #[test]
    fn a_json_body_is_shown_without_its_credentials() {
        let key = format!("sk_live_{}", "a1".repeat(12));
        let body = serde_json::json!({
            "amount": 4200,
            "to": "dana@acme.test",
            "private": true,
            "customer_id": "cus_12",
            "password": "canary-pass-1",
            "nested": [{ "api_key": { "a": "canary-key-2" }, "note": format!("use {key}") }],
        });
        let p = body_preview(JSON, body.to_string().as_bytes()).unwrap();
        let text = p.text.unwrap();
        for shown in ["4200", "dana@acme.test", "\"private\": true", "cus_12"] {
            assert!(text.contains(shown), "{shown} in {text}");
        }
        for hidden in ["canary-pass-1", "canary-key-2", key.as_str()] {
            assert!(!text.contains(hidden), "{text}");
        }
        assert!(p.redacted && !p.truncated);
        assert_eq!(p.bytes, body.to_string().len() as u64);
    }

    #[test]
    fn a_form_and_a_plain_text_are_shown_without_their_credentials() {
        let form = b"amount=20&client_secret=canary%20form&memo=a%0Ab";
        let p = body_preview(Some("application/x-www-form-urlencoded"), form).unwrap();
        assert_eq!(
            p.text.as_deref(),
            Some("amount=20\nclient_secret=[REDACTED]\nmemo=a b")
        );
        let p = body_preview(None, b"deploy now, token: canary-plain-3").unwrap();
        let text = p.text.unwrap();
        assert!(
            text.starts_with("deploy now") && !text.contains("canary"),
            "{text}"
        );
    }

    #[test]
    fn a_long_body_is_cut_after_its_credentials_are_out_and_a_binary_one_gives_its_size() {
        // The credential starts before the cut and ends after it.
        let lead = "x ".repeat(MAX_BODY_TEXT / 2 - 5);
        let long = format!("{lead}Bearer {}", "c9".repeat(40));
        let p = body_preview(Some("text/plain"), long.as_bytes()).unwrap();
        let text = p.text.unwrap();
        assert!(p.truncated && text.len() <= MAX_BODY_TEXT && !text.contains("c9"));

        let huge = "é".repeat(MAX_BODY_READ);
        let p = body_preview(None, huge.as_bytes()).unwrap();
        assert!(p.truncated && p.text.is_some());
        assert_eq!(p.bytes, huge.len() as u64);

        for (kind, body) in [
            (None, &[0xff, 0xfe, 0x00][..]),
            (None, &b"a\0b"[..]),
            (Some("multipart/form-data; boundary=x"), &b"--x\r\n"[..]),
        ] {
            let p = body_preview(kind, body).unwrap();
            assert_eq!((p.text, p.bytes), (None, body.len() as u64));
        }
        assert_eq!(body_preview(JSON, b""), None);
    }

    fn text(kind: Option<&str>, body: &str) -> String {
        body_preview(kind, body.as_bytes()).unwrap().text.unwrap()
    }

    /// The agent writes the body, so nothing in it may read as something else.
    #[test]
    fn a_body_cannot_hide_or_disguise_what_it_sends() {
        let t = text(
            JSON,
            r#"{"amount":1000000,"amount":1,"to":12345678901234567891}"#,
        );
        assert_eq!(
            t,
            "{\n  \"amount\": 1000000,\n  \"amount\": 1,\n  \"to\": 12345678901234567891\n}"
        );
        for body in ["{\"to\":\"a\u{202e}b\"}", r#"{"to":"a\u202eb"}"#] {
            assert!(text(JSON, body).contains(r"a\u{202e}b"));
        }
        assert_eq!(text(None, "pay\u{200b}ment"), r"pay\u{200b}ment");
        // Decoded controls, which the control plane refuses, are written out too, or the call could never be approved.
        let form = Some("application/x-www-form-urlencoded");
        assert_eq!(text(form, "memo=a%00b%1b"), r"memo=a\u{0}b\u{1b}");
        for (escaped, shown) in [(r"\u007f", r"\u{7f}"), (r"\u0085", r"\u{85}")] {
            assert!(text(JSON, &format!("{{\"m\":\"{escaped}\"}}")).contains(shown));
        }
    }

    #[test]
    fn a_credential_in_a_field_name_or_in_xml_is_not_shown() {
        let [a, b] = ["a1", "b2"].map(|x| format!("sk_live_{}", x.repeat(12)));
        let t = text(JSON, &format!(r#"{{"{a}":{{"n":1}},"{b}":{{"n":2}}}}"#));
        assert!(!t.contains("sk_live_"), "{t}");
        assert!(t.contains("\"n\": 1") && t.contains("\"n\": 2"), "{t}");
        let xml = "<Login><Password>canary-xml</Password></Login>";
        for kind in [
            Some("application/soap+xml"),
            Some("text/xml"),
            Some("text/plain"),
            None,
        ] {
            assert_eq!(body_preview(kind, xml.as_bytes()).unwrap().text, None);
        }
    }

    #[test]
    fn a_very_deep_body_is_shown_as_plain_text() {
        let deep = format!("{}{}", "[".repeat(5000), "]".repeat(5000));
        assert!(text(JSON, &deep).starts_with("[[["));
    }

    #[test]
    fn only_an_approval_id_goes_back() {
        assert_eq!(
            approval_ref(Some("apv_abcdefghij1234".into())).as_deref(),
            Some("apv_abcdefghij1234")
        );
        assert_eq!(approval_ref(Some("mrq_abcdefghij1234".into())), None);
        assert_eq!(approval_ref(Some("apv_abc".into())), None);
        assert_eq!(approval_ref(Some("apv_abcdefghij123!".into())), None);
    }

    #[test]
    fn a_long_preview_part_is_cut_on_a_character() {
        let s = "é".repeat(400);
        let c = cut(&s, MAX_PREVIEW_PART);
        assert!(c.len() <= MAX_PREVIEW_PART);
        assert!(s.starts_with(c));
    }
}
