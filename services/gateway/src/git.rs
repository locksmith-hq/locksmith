//! Git delegation over HTTPS (D1): the binding shape that says which repositories a secret may
//! be used for through `/git/{host}/{owner}/{repo}/...`, and the smart-HTTP path allow-list.
//!
//! This module holds the contract (D1 task 1.1): [`GitBinding`], [`GitService`] and the pure path
//! check [`GitBinding::authorize`]. It never touches a credential value.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::Response;
use base64::Engine as _;
use ls_agent_token::limits::GitAccess;
use ls_proxy::github::{Credential, TokenCache, parse_credential, pat_header, upstream_token};
use ls_redact::{MIN_ENCODED_LEN, Redactor, Secret};
use reqwest::header::{HeaderName, HeaderValue};
use serde::Deserialize;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::approvals::{HeldAction, PassGuard, Refused};
use crate::audit::{EventKind, Method as AuditMethod, Outcome, RelayEvent};
use crate::auth::{AgentIdentity, AuthError};
use crate::config::Binding;
use crate::decrypt::{DecryptError, MaterialError};
use crate::egress::{self, EgressError};
use crate::git_push::{self, Push};
use crate::grants::{git_access, key_names};
use crate::relay::{Relay, error, error_held, try_later};

mod handle;

use handle::*;

/// What a Git operation does to the repository; a grant for one does not allow the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GitService {
    /// `git-upload-pack`: clone and fetch.
    Fetch,
    /// `git-receive-pack`: push.
    Push,
}

impl GitService {
    /// The ledger event name for a completed operation.
    pub fn event(self) -> &'static str {
        match self {
            GitService::Fetch => "git.fetch",
            GitService::Push => "git.push",
        }
    }

    /// The smart-HTTP service path segment.
    fn path(self) -> &'static str {
        match self {
            GitService::Fetch => "git-upload-pack",
            GitService::Push => "git-receive-pack",
        }
    }

    /// The `info/refs` query for this service.
    fn query(self) -> &'static str {
        match self {
            GitService::Fetch => "service=git-upload-pack",
            GitService::Push => "service=git-receive-pack",
        }
    }
}

/// One allowed Git use of a secret: the host, the repositories under a prefix, the services.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitBinding {
    pub secret_id: Uuid,
    /// Exact host, lowercase, no scheme, port or path (for example `github.com`).
    pub host: String,
    /// `owner` (every repository of the owner) or `owner/repo` (exactly that repository).
    pub repo_prefix: String,
    /// Allowed services; empty is rejected by validation.
    pub services: Vec<GitService>,
    /// Permit the host to resolve to a private or loopback address (the local test fixture).
    #[serde(default)]
    pub allow_private_hosts: bool,
    /// Secret version injected (Git requests carry none). The control plane names the newest; 1 in a bindings file.
    #[serde(default = "default_version")]
    pub version: u32,
    /// Upstream port; the scheme's default when unset. For a local fixture or a GHES port.
    #[serde(default)]
    pub port: Option<u16>,
    /// Call the upstream over plain `http` (only with `allow_private_hosts`: the test fixture).
    #[serde(default)]
    pub plain_http: bool,
}

fn default_version() -> u32 {
    1
}

/// Why a Git request is not allowed. Carries no request data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitDenied {
    /// Not one of the three smart-HTTP paths.
    PathNotAllowed,
    /// Host or repository is outside the binding.
    NotBound,
    /// The binding does not allow this service.
    ServiceNotAllowed,
}

/// A request that passed [`GitBinding::authorize`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitTarget {
    pub owner: String,
    pub repo: String,
    pub service: GitService,
    /// `info/refs` advertisement (GET) rather than the service call (POST).
    pub advertisement: bool,
}

fn valid_segment(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

impl GitBinding {
    /// Field name of the first invalid field, for the config error.
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        let host_ok = !self.host.is_empty()
            && self.host == self.host.to_ascii_lowercase()
            && self
                .host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'));
        if !host_ok {
            return Err("host");
        }
        let mut parts = self.repo_prefix.split('/');
        let (owner, repo) = (parts.next(), parts.next());
        let shape_ok = owner.is_some_and(valid_segment)
            && repo.is_none_or(valid_segment)
            && parts.next().is_none();
        if !shape_ok {
            return Err("repo_prefix");
        }
        if self.services.is_empty() {
            return Err("services");
        }
        if self.version == 0 {
            return Err("version");
        }
        if self.port == Some(0) || (self.plain_http && !self.allow_private_hosts) {
            return Err("port");
        }
        Ok(())
    }

    /// `scheme://host[:port]`, the origin the egress check pins the credential to.
    fn origin(&self) -> String {
        let scheme = if self.plain_http { "http" } else { "https" };
        match self.port {
            Some(p) => format!("{scheme}://{}:{p}", self.host),
            None => format!("{scheme}://{}", self.host),
        }
    }

    fn covers(&self, owner: &str, repo: &str) -> bool {
        match self.repo_prefix.split_once('/') {
            Some((o, r)) => o.eq_ignore_ascii_case(owner) && r.eq_ignore_ascii_case(repo),
            None => self.repo_prefix.eq_ignore_ascii_case(owner),
        }
    }

    /// Check a request before any credential is read. `path` is what follows
    /// `/git/{host}/` (`owner/repo[.git]/info/refs`, `.../git-upload-pack`,
    /// `.../git-receive-pack`), `query` the raw query string, `post` the method.
    pub fn authorize(
        &self,
        host: &str,
        path: &str,
        query: Option<&str>,
        post: bool,
    ) -> Result<GitTarget, GitDenied> {
        let segs: Vec<&str> = path.split('/').collect();
        let (owner, repo_raw, tail) = match segs.as_slice() {
            [o, r, rest @ ..] if !rest.is_empty() => (*o, *r, rest.join("/")),
            _ => return Err(GitDenied::PathNotAllowed),
        };
        let (service, advertisement) = match (tail.as_str(), post, query) {
            ("info/refs", false, Some("service=git-upload-pack")) => (GitService::Fetch, true),
            ("info/refs", false, Some("service=git-receive-pack")) => (GitService::Push, true),
            ("git-upload-pack", true, None) => (GitService::Fetch, false),
            ("git-receive-pack", true, None) => (GitService::Push, false),
            _ => return Err(GitDenied::PathNotAllowed),
        };
        let repo = repo_raw.strip_suffix(".git").unwrap_or(repo_raw);
        if !valid_segment(owner) || !valid_segment(repo) {
            return Err(GitDenied::PathNotAllowed);
        }
        if !host.eq_ignore_ascii_case(&self.host) || !self.covers(owner, repo) {
            return Err(GitDenied::NotBound);
        }
        if !self.services.contains(&service) {
            return Err(GitDenied::ServiceNotAllowed);
        }
        Ok(GitTarget {
            owner: owner.to_owned(),
            repo: repo.to_owned(),
            service,
            advertisement,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// The route (D1 task 2): authorize, egress-check, only then decrypt, then stream.
// ---------------------------------------------------------------------------------------------

/// Timeouts for the streamed upstream call.
#[derive(Debug, Clone, Copy)]
pub struct GitOptions {
    pub connect_timeout: Duration,
    /// Whole exchange, including the streamed bodies.
    pub total_timeout: Duration,
    /// Longest wait for the next chunk from the upstream.
    pub idle_timeout: Duration,
}

impl Default for GitOptions {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            total_timeout: Duration::from_secs(30 * 60),
            idle_timeout: Duration::from_secs(60),
        }
    }
}

/// Git-specific gateway state: timeouts and the GitHub App installation-token cache
/// (`ls-proxy::github`).
pub struct GitState {
    options: GitOptions,
    tokens: TokenCache,
    /// App credentials are used for `github.com` only, unless the API base is overridden (tests).
    apps_any_host: bool,
}

impl Default for GitState {
    fn default() -> Self {
        Self {
            options: GitOptions::default(),
            tokens: TokenCache::new("https://api.github.com"),
            apps_any_host: false,
        }
    }
}

impl GitState {
    pub fn with_options(mut self, options: GitOptions) -> Self {
        self.options = options;
        self
    }

    /// Mint installation tokens at `api_base` and allow App credentials for any bound host
    /// (a GitHub Enterprise API or the local test fixture).
    pub fn with_api_base(mut self, api_base: &str) -> Self {
        self.tokens = TokenCache::new(api_base);
        self.apps_any_host = true;
        self
    }
}

/// Request headers passed upstream. Everything else, `Authorization` above all (it holds the
/// agent token), is dropped.
const FORWARD_REQUEST_HEADERS: &[&str] = &[
    "content-type",
    "content-encoding",
    "accept",
    "git-protocol",
    "user-agent",
];

/// Response headers passed back.
const FORWARD_RESPONSE_HEADERS: &[&str] = &[
    "content-type",
    "cache-control",
    "expires",
    "pragma",
    "content-encoding",
];

/// Pick the binding that allows this request among those the agent holds a grant for. When none
/// does, the most specific reason (service, then repository, then path) and the secret to name in
/// the denial event: the binding that refused the service, else the first the agent may use
/// (`None` when it holds no Git grant at all, so there is no secret to name).
fn select<'a>(
    bindings: impl IntoIterator<Item = &'a GitBinding>,
    granted: impl Fn(Uuid) -> bool,
    host: &str,
    path: &str,
    query: Option<&str>,
    post: bool,
) -> Result<(&'a GitBinding, GitTarget), (GitDenied, Option<Uuid>)> {
    let mut reason = GitDenied::NotBound;
    let mut path_denied = false;
    let (mut first, mut service_denied) = (None, None);
    for b in bindings.into_iter().filter(|b| granted(b.secret_id)) {
        first.get_or_insert(b.secret_id);
        match b.authorize(host, path, query, post) {
            Ok(t) => return Ok((b, t)),
            Err(GitDenied::PathNotAllowed) => path_denied = true,
            Err(GitDenied::ServiceNotAllowed) => {
                reason = GitDenied::ServiceNotAllowed;
                service_denied.get_or_insert(b.secret_id);
            }
            Err(GitDenied::NotBound) => {}
        }
    }
    if path_denied && reason == GitDenied::NotBound {
        reason = GitDenied::PathNotAllowed;
    }
    Err((reason, service_denied.or(first)))
}

/// Largest buffered upstream body (an error page, or any response that is not a Git stream). A
/// larger one is withheld rather than relayed unscanned.
pub(crate) const MAX_SCANNED_BODY: usize = 64 * 1024;

/// A `2xx` Git smart-HTTP stream (`application/x-git-*`): pack data and pkt-lines, relayed raw.
/// Rewriting it would break the pkt-line lengths and corrupt packs, so only the headers are
/// scanned; the upstream is the host the owner bound the credential to.
fn is_git_stream(status: StatusCode, headers: &reqwest::header::HeaderMap) -> bool {
    status.is_success()
        && headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.trim_start()
                    .to_ascii_lowercase()
                    .starts_with("application/x-git-")
            })
}

/// Every form of the upstream credential the redactor knows: the token and the
/// `Basic base64("x-access-token:" + token)` header form. `None` when the token is too short
/// for its encoded forms to be matched (an echo could not be caught: fail closed).
fn redactor_for(token: &str) -> Option<Redactor> {
    if token.len() < MIN_ENCODED_LEN {
        return None;
    }
    let mut secret = Secret::new("SECRET", token.as_bytes());
    secret.basic_auth_user = Some("x-access-token".to_owned());
    Some(Redactor::new(&[secret]))
}

/// Allow-listed upstream headers with the credential redacted, or `None` when a value still
/// matches afterwards (withhold the response).
fn scan_headers(
    redactor: &Redactor,
    headers: &reqwest::header::HeaderMap,
) -> Option<Vec<(&'static str, HeaderValue)>> {
    let mut out = Vec::new();
    for name in FORWARD_RESPONSE_HEADERS {
        for v in headers.get_all(*name) {
            let clean = redactor.redact_all(v.as_bytes());
            if !redactor.find(&clean).is_empty() {
                return None;
            }
            out.push((*name, HeaderValue::from_bytes(&clean).ok()?));
        }
    }
    Some(out)
}

/// Read an upstream body (at most [`MAX_SCANNED_BODY`]), redact it and re-check. `None` withholds.
async fn scan_body(mut resp: reqwest::Response, redactor: &Redactor) -> Option<Vec<u8>> {
    let encoded = resp
        .headers()
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"));
    if encoded {
        return None;
    }
    let mut raw = Zeroizing::new(Vec::new());
    while let Ok(Some(chunk)) = resp.chunk().await {
        if raw.len() + chunk.len() > MAX_SCANNED_BODY {
            return None;
        }
        raw.extend_from_slice(&chunk);
    }
    // A failed read ends the loop early; the redacted partial body is still safe, but a
    // truncated error page helps nobody, so only a clean end is relayed.
    let clean = redactor.redact_all(&raw);
    redactor.find(&clean).is_empty().then_some(clean)
}

/// What goes back to the agent: a Git stream as it comes, or a scanned, redacted body.
enum Payload {
    Stream(reqwest::Response),
    Text(Vec<u8>),
}

/// One Git ledger event: ids, the bound host and closed codes only.
fn git_event(
    kind: EventKind,
    agent: &AgentIdentity,
    binding: &GitBinding,
    post: bool,
    status: Option<u16>,
) -> RelayEvent {
    RelayEvent {
        kind,
        agent_id: agent.agent_id,
        session: agent.session,
        secret_id: binding.secret_id,
        version: binding.version,
        method: Some(if post {
            AuditMethod::Post
        } else {
            AuditMethod::Get
        }),
        host: Some(binding.host.clone()),
        port: binding.port,
        status,
        attempt_id: None,
        issued: None,
        internal: false,
        refused_by: None,
        approval_id: None,
    }
}

/// Record a refusal as `git.denied` (one try: the call is refused either way).
async fn deny(
    relay: &Relay,
    agent: &AgentIdentity,
    binding: &GitBinding,
    post: bool,
    why: Outcome,
) {
    let ev = git_event(EventKind::GitDenied(why), agent, binding, post, None);
    if let Err(e) = relay.audit().append(ev).await {
        tracing::error!(agent_id = %agent.agent_id, error.message = %e, "git denied event not appended");
    }
}

fn challenge(request_id: &str) -> Response {
    let mut r = error(StatusCode::UNAUTHORIZED, "unauthenticated", request_id);
    r.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"locksmith\""),
    );
    r
}

/// Axum entry point for `/git/{host}/{*rest}`: `503` until the relay is configured.
pub async fn route(
    State(state): State<crate::app::AppState>,
    Path((host, rest)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: Body,
) -> Response {
    match state.relay() {
        Some(relay) => handle(relay, &host, &rest, method, headers, query, body).await,
        None => fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            &Uuid::new_v4().to_string(),
        ),
    }
}

#[cfg(test)]
#[path = "git_fixture_tests.rs"]
mod fixture_tests;

#[cfg(test)]
mod tests;
