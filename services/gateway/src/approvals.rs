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

mod preview;

pub use preview::*;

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
    ls_proxy::aws::sigv4::hex(&h.finalize())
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
pub(crate) mod testkit;

#[cfg(test)]
mod tests;
