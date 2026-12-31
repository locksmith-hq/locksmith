//! Agent remote mode (S4), shared by `smith login --agent|grants|relay` and the `locksmith-mcp`
//! tools `list_grants` and `relay_request`.
//!
//! `smith login --agent` exchanges an enrollment secret at the control plane's
//! `POST /v1/agent-tokens` for a short-lived agent token. Only that token, its expiry and the two
//! endpoints are kept, in `agent.json` under the config dir with mode 0600. The enrollment secret
//! is never stored. Grants and relay calls go to the gateway (`GET /v1/grants`, `POST /v1/relay`)
//! with the token.
//!
//! Secrets live in `secrecy` types (no Debug, Display or Clone). Everything returned for display
//! is passed through `ls-redact` with the token as the secret, and errors are fixed slugs: no
//! server or transport text reaches the caller. Honest label: containment, not prevention (a
//! compromised agent can use its token until it expires).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_redact::{Redactor, Secret};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

pub mod identity;
mod known_service;
mod service_account;
mod workload;
pub mod workspace_export;
pub use known_service::{KNOWN_SERVICES, known_service};
pub use service_account::*;
pub use workload::*;
mod scan;
pub use scan::*;
pub mod mcp;

/// Environment variable holding the enrollment secret (alternative to stdin).
pub const ENROLLMENT_ENV: &str = "LOCKSMITH_ENROLLMENT_SECRET";
/// Control plane base URL.
pub const CONTROL_PLANE_ENV: &str = "LOCKSMITH_CONTROL_PLANE_URL";
/// Gateway base URL.
pub const GATEWAY_ENV: &str = "LOCKSMITH_GATEWAY_URL";
/// The conversation this command is run in, said to the gateway: what the agent does belongs to one session there.
const CONVERSATION_HEADER: &str = "x-locksmith-conversation";
/// Where the agents that say it put the id of the conversation, for the commands they run.
const CONVERSATION_ENVS: [&str; 2] = ["CLAUDE_CODE_SESSION_ID", "CODEX_SESSION_ID"];
/// Git's user name at the gateway when no conversation is known.
const GIT_USER: &str = "locksmith-agent";
/// State file name under the config dir.
pub const STATE_FILE: &str = "agent.json";
/// Largest response read from the gateway or control plane. The gateway caps an upstream answer at 10 MiB, which is 14 in
/// base64, and as text grows with every character JSON escapes.
const MAX_RESPONSE: u64 = 24 * 1024 * 1024;
/// Request headers a caller may not set on a relayed request: the gateway injects the credential,
/// so a caller-supplied one is either a leak or a confused-deputy attempt.
pub const CREDENTIAL_HEADERS: &[&str] = &["authorization", "proxy-authorization", "cookie"];

/// An id as agents give them, and as the gateway takes them.
fn is_conversation(id: &str) -> bool {
    let good = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':');
    (1..=200).contains(&id.len()) && id.bytes().all(good)
}

/// The conversation this process was started in, when the agent that started it says one.
fn started_in() -> Option<String> {
    conversation(|name| std::env::var(name).ok())
}

fn conversation(env: impl Fn(&str) -> Option<String>) -> Option<String> {
    let id = CONVERSATION_ENVS.iter().find_map(|name| env(name))?;
    is_conversation(&id).then_some(id)
}

/// Whether an error is the caller's input (usage) or anything else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Usage,
    Failure,
}

/// A fixed, value-free message. Never carries server, transport or secret text.
#[derive(Debug)]
pub struct Error {
    pub kind: ErrorKind,
    pub message: String,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

fn fail(msg: &str) -> Error {
    Error {
        kind: ErrorKind::Failure,
        message: msg.to_owned(),
    }
}

fn usage(msg: &str) -> Error {
    Error {
        kind: ErrorKind::Usage,
        message: msg.to_owned(),
    }
}

/// What the state file holds: the short-lived token, its expiry and the endpoints. Nothing else.
/// No Debug or Clone (the token is a bearer credential).
pub struct State {
    token: SecretString,
    expires_at: u64,
    control_plane_url: String,
    gateway_url: String,
    /// The conversation the calls are of ([`Self::in_conversation`]). Never in the file.
    conversation: Option<String>,
}

#[derive(Serialize)]
struct StateOut<'a> {
    access_token: &'a str,
    expires_at_unix: u64,
    control_plane_url: &'a str,
    gateway_url: &'a str,
}

#[derive(Deserialize)]
struct StateIn {
    access_token: String,
    expires_at_unix: u64,
    control_plane_url: String,
    gateway_url: String,
}

impl State {
    /// `<config dir>/agent.json`.
    pub fn path() -> PathBuf {
        ls_core::config_dir().join(STATE_FILE)
    }

    /// Unix expiry of the token.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Write atomically with mode 0600 (the file never exists with wider permissions).
    pub fn save(&self) -> Result<()> {
        self.save_to(&Self::path())
    }

    fn save_to(&self, path: &Path) -> Result<()> {
        let dir = path.parent().map(PathBuf::from).unwrap_or_default();
        ls_platform::fs::ensure_private_dir(&dir)
            .map_err(|_| fail("cannot create the state directory"))?;
        let mut body = Zeroizing::new(
            serde_json::to_vec(&StateOut {
                access_token: self.token.expose_secret(),
                expires_at_unix: self.expires_at,
                control_plane_url: &self.control_plane_url,
                gateway_url: &self.gateway_url,
            })
            .map_err(|_| fail("cannot encode the state file"))?,
        );
        let tmp = dir.join(format!(".{}.tmp", uuid::Uuid::new_v4()));
        let write = || -> std::io::Result<()> {
            let _ = std::fs::remove_file(&tmp);
            let mut f = ls_platform::fs::PrivateFile::new()
                .create_new(true)
                .open(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
            std::fs::rename(&tmp, path)
        };
        let r = write();
        body.zeroize();
        if r.is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err(fail("cannot write the state file"));
        }
        Ok(())
    }

    /// Read the state file; refused when it is accessible to group or others.
    pub fn load() -> Result<State> {
        Self::load_from(&Self::path())
    }

    fn load_from(path: &Path) -> Result<State> {
        let raw = std::fs::read(path)
            .map(Zeroizing::new)
            .map_err(|_| fail("not logged in: run `smith login --agent`"))?;
        // Unix: no group/other mode bits (0600); Windows: owner-only ACL. An unreadable ACL fails
        // closed like an open one.
        if !ls_platform::fs::is_private(path).unwrap_or(false) {
            return Err(fail(
                "the agent state file is accessible to others (expected mode 0600 or an \
                 owner-only ACL); run `smith login --agent` again",
            ));
        }
        let s: StateIn = serde_json::from_slice(&raw)
            .map_err(|_| fail("the agent state file is unreadable: run `smith login --agent`"))?;
        Ok(State {
            token: SecretString::from(s.access_token),
            expires_at: s.expires_at_unix,
            control_plane_url: s.control_plane_url,
            gateway_url: s.gateway_url,
            conversation: started_in(),
        })
    }

    /// Load a token that is still valid. An expired one is renewed at the same control plane when
    /// the caller's environment holds the enrollment secret ([`ENROLLMENT_ENV`], as `smith login
    /// --agent` reads it); the secret is never stored, so without it the agent logs in again.
    pub fn load_fresh() -> Result<State> {
        let st = Self::load()?;
        let Err(expired) = st.ensure_fresh() else {
            return Ok(st);
        };
        match std::env::var(ENROLLMENT_ENV).map(Zeroizing::new) {
            Ok(secret) if !secret.trim().is_empty() => {
                let secret = SecretString::from(secret.trim().to_owned());
                login(&st.control_plane_url, &st.gateway_url, &secret).map(|(st, _)| st)
            }
            _ => Err(expired),
        }
    }

    /// Token still valid (30 s margin), else a clear instruction.
    pub fn ensure_fresh(&self) -> Result<()> {
        if now_unix() + 30 >= self.expires_at {
            return Err(fail(
                "the agent token has expired: run `smith login --agent`, or set \
                 LOCKSMITH_ENROLLMENT_SECRET to have it renewed by itself",
            ));
        }
        Ok(())
    }

    /// Gateway base URL (no trailing slash).
    pub fn gateway_url(&self) -> &str {
        &self.gateway_url
    }

    /// The conversation of an agent that the next calls are of, by the agent's own id, or none. A command that an agent
    /// runs has it from the start; a process that outlives a conversation says it for each call.
    pub fn in_conversation(mut self, id: Option<&str>) -> Self {
        self.conversation = id.filter(|id| is_conversation(id)).map(str::to_owned);
        self
    }

    /// The header that says the conversation to the gateway: what the agent does belongs to one session there.
    fn said(&self) -> HeaderMap {
        let id = self
            .conversation
            .as_deref()
            .and_then(|id| HeaderValue::from_str(id).ok());
        id.map(|id| (HeaderName::from_static(CONVERSATION_HEADER), id))
            .into_iter()
            .collect()
    }

    /// Git credential-helper answer (`username=` / `password=` lines). The only place the token
    /// leaves this crate, and only toward Git, which sends it to the gateway as the Basic password.
    /// The user name says the conversation, as [`Self::said`] does elsewhere.
    pub fn git_credential_lines(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "username={}\npassword={}\n",
            match &self.conversation {
                Some(id) => format!("conversation={id}"),
                None => GIT_USER.to_owned(),
            },
            self.token.expose_secret()
        ))
    }

    /// The agent token as a secret, for `smith db connect --gateway`: the caller puts it in a
    /// child process environment (`PGPASSWORD`) and nowhere else.
    pub fn token_secret(&self) -> SecretString {
        SecretString::from(self.token.expose_secret().to_owned())
    }

    /// Redactor for this agent's own token.
    pub fn redactor(&self) -> Redactor {
        Redactor::new(&[Secret::new("TOKEN", self.token.expose_secret().as_bytes())])
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `https`, or `http` on loopback only; no credentials, query or fragment. Returned without a
/// trailing slash.
pub fn parse_endpoint(raw: &str) -> Result<String> {
    let bad = || fail("endpoint must be an https URL (http only on localhost) without credentials");
    let url = Url::parse(raw).map_err(|_| bad())?;
    let loopback = match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(a)) => a.is_loopback(),
        Some(url::Host::Ipv6(a)) => a.is_loopback(),
        None => return Err(bad()),
    };
    let scheme_ok = url.scheme() == "https" || (url.scheme() == "http" && loopback);
    if !scheme_ok
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(bad());
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

/// The hex SHA-256 of a request body, for `x-amz-content-sha256`. The cloud API sits behind
/// CloudFront, which signs each request to its Lambda origin and needs the client to state the
/// body's hash on a POST; a self-hosted API ignores the header.
pub fn body_sha256(body: &[u8]) -> String {
    use sha2::Digest as _;
    hex(&sha2::Sha256::digest(body))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn client() -> Result<reqwest::blocking::Client> {
    let err = || fail("cannot build the HTTP client");
    ls_http::blocking_builder()
        .map_err(|_| err())?
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(45))
        .build()
        .map_err(|_| err())
}

/// Send one request to the control plane or the gateway, under an id both ends log. With `LOCKSMITH_LOG=debug` the
/// outcome goes to stderr (never stdout, which holds the answer or the MCP protocol): the call's name, the status or
/// failure, how long it took and the id to look for in the server's log. Never a URL, header or body.
fn send(
    call: &'static str,
    request: reqwest::blocking::RequestBuilder,
) -> Result<reqwest::blocking::Response> {
    let id = uuid::Uuid::new_v4();
    let started = std::time::Instant::now();
    let sent = request.header("x-request-id", id.to_string()).send();
    if debug_on() {
        let outcome = match &sent {
            Ok(resp) => format!("answered {}", resp.status().as_u16()),
            Err(e) => format!("failed ({})", ls_http::error_type(e)),
        };
        // The gateway numbers some calls itself; its answer then carries the id its log has.
        let id = sent
            .as_ref()
            .ok()
            .and_then(|r| r.headers().get("x-request-id")?.to_str().ok()?.parse().ok())
            .unwrap_or(id);
        eprintln!(
            "locksmith debug: {call} {outcome} in {} ms, request_id={id}",
            started.elapsed().as_millis()
        );
    }
    sent.map_err(|e| transport(&e))
}

fn debug_on() -> bool {
    std::env::var("LOCKSMITH_LOG").is_ok_and(|v| v.eq_ignore_ascii_case("debug"))
}

/// Bounded read of a response body into a zeroizing buffer.
fn read_body(resp: reqwest::blocking::Response) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::new());
    resp.take(MAX_RESPONSE + 1)
        .read_to_end(&mut buf)
        .map_err(|_| fail("the server response could not be read"))?;
    if buf.len() as u64 > MAX_RESPONSE {
        return Err(fail("the server response is too large"));
    }
    Ok(buf)
}

fn transport(e: &reqwest::Error) -> Error {
    fail(if e.is_timeout() {
        "request timed out"
    } else if e.is_connect() {
        "cannot connect to the server"
    } else {
        "request failed"
    })
}

/// Fixed slug from a gateway/control-plane error body (`{"error": "slug"}`, or a problem's
/// `type`, `urn:locksmith:problem:<slug>`); never other text.
pub fn error_slug(body: &[u8]) -> String {
    let v = serde_json::from_slice::<Value>(body).ok();
    let field = |name: &str| {
        v.as_ref()
            .and_then(|v| v.get(name))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let slug = field("error")
        .or_else(|| {
            field("type").map(|t| t.strip_prefix(PROBLEM_URN).map(str::to_owned).unwrap_or(t))
        })
        .unwrap_or_default();
    let ok = !slug.is_empty()
        && slug.len() <= 48
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if ok { slug } else { "unknown".to_owned() }
}

/// The prefix of a control plane problem's `type`.
const PROBLEM_URN: &str = "urn:locksmith:problem:";

/// The gateway's answer while an admin has paused every agent of the org (T8).
pub const AGENTS_PAUSED: &str = "agents_paused";

/// What a hold reads as: the hold first, then the code, so `smith relay` says the workspace is paused instead of
/// leading with an HTTP status (self-host trial 8).
const WORKSPACE_HELD: &str = "this workspace is paused: an admin or a plan limit has stopped agents for \
     now; an admin can see why and resume it in the console";

fn http_fail(status: reqwest::StatusCode, body: &[u8], what: &str) -> Error {
    let held =
        status.as_u16() == 423 || (status.as_u16() == 403 && error_slug(body) == "workspace_held");
    if held {
        return Error {
            kind: ErrorKind::Failure,
            message: format!(
                "{what} refused: {WORKSPACE_HELD} ({} {})",
                status.as_u16(),
                error_slug(body)
            ),
        };
    }
    let hint = match status.as_u16() {
        401 => " (token or enrollment secret not accepted)",
        403 if error_slug(body) == "agent_blocked" => {
            " (an admin blocked this agent; an admin can unblock it on the Agents page)"
        }
        403 if error_slug(body) == "member_removed" => {
            " (the person who connected this agent is no longer a member of this workspace, so it \
             can no longer use the workspace's keys; if you were added back, sign in again)"
        }
        403 if matches!(
            error_slug(body).as_str(),
            "account_suspended" | "account-suspended"
        ) =>
        {
            " (the account of the person who connected this agent is suspended; signing in again does \
             not help, contact Locksmith support)"
        }
        403 if error_slug(body) == "workspace_deleted" => {
            " (this workspace was deleted; its agents work again only if an owner restores it)"
        }
        403 if error_slug(body) == AGENTS_PAUSED => {
            " (an admin paused this workspace's agents; ask them to resume agents)"
        }
        403 if error_slug(body) == "no_grant" => {
            " (not granted: ask an owner or admin to give this agent access to the key; `smith grants` \
             lists what it may use)"
        }
        403 if error_slug(body) == "approval_required" => {
            " (waiting for a person: this call needs an approval; send it again once it is approved)"
        }
        403 if error_slug(body) == "approval_denied" => {
            " (a person denied this call; ask them before trying anything else)"
        }
        403 if error_slug(body) == "limit_denied" => {
            " (the grant's rules do not allow this method or path; an owner or admin can change them on \
             the Grants page)"
        }
        403 if error_slug(body) == "host_key_mismatch" => {
            " (nothing was signed: the server that answered is not the one saved for this key; an owner or admin checks \
             the server's key in the console if it was replaced)"
        }
        403 if error_slug(body) == "user_not_allowed" => {
            " (nothing was signed: this key logs in as another user; `smith ssh list` shows which)"
        }
        403 if error_slug(body) == "not_a_login" => {
            " (nothing was signed: these keys only log in to their own server)"
        }
        502 if error_slug(body) == "ssh_key_unusable" => {
            " (nothing was signed: the saved private key does not belong to the public key saved with this server; an \
             owner or admin adds the server again in the console)"
        }
        403 if error_slug(body) == "vend_disabled" => {
            " (this key's binding does not hand credentials to agents; an owner or admin can turn that on \
             on the Bindings page, or send the call with `smith relay`)"
        }
        403 if error_slug(body) == "grant_not_enforceable" => {
            " (the access given is narrower than these credentials can be held to; send the call with \
             `smith relay`, or ask an owner or admin for full access)"
        }
        403 if error_slug(body) == "access_ends_soon" => {
            " (this agent's access ends in less than 15 minutes, and AWS makes no credentials that short; ask for more \
             time in the console, under Approvals)"
        }
        400 if error_slug(body) == "binding_ambiguous" => {
            " (this agent can use more than one: name one with --secret-id; `smith grants` lists them)"
        }
        429 if error_slug(body) == "approvals_busy" => {
            " (too many calls already wait for an approval; try again once some are answered)"
        }
        429 => " (too many calls: wait a moment and try again)",
        502 if error_slug(body) == "secret_too_short" => {
            " (nothing was sent: the key's value is shorter than 8 characters, too short to keep out of \
             answers; store its full value as a new version)"
        }
        502 if error_slug(body) == "secret_unusable" => {
            " (nothing was sent: the key's value does not fit the way it is bound; check its value and \
             its binding)"
        }
        502 if error_slug(body) == "response_withheld" => {
            " (the service answered, but the answer could not be made safe to show)"
        }
        403 if error_slug(body) == "denied_address" => {
            " (refused: the URL's host resolves to a private or internal address; on a self-hosted \
             install an owner can list it in LOCKSMITH_INTERNAL_HOSTS and bind the key to it)"
        }
        403 if error_slug(body) == "binding_required" => {
            " (refused: this key is in a production environment and has no binding yet; an owner or \
             admin binds it to its service on the Bindings page)"
        }
        // `denied`: the URL's host is not the one bound to the key.
        403 if what == "relay" => {
            " (refused: check that the URL's host is the one bound to the key; `smith grants` shows that host. To use the key with another host, such as a \
             self-hosted GitLab, a workspace owner or admin binds it to that host on the Bindings \
             page; a self-hosted install also lists an internal host in \
             LOCKSMITH_INTERNAL_HOSTS)"
        }
        403 if what == "kms" => {
            " (refused: check that this agent has a grant on the key for this operation, and that \
             the key is enabled)"
        }
        404 if what == "kms" && error_slug(body) == "key_not_found" => {
            " (no such key in this workspace: use the key's id from the console)"
        }
        403 => " (refused)",
        _ => "",
    };
    Error {
        kind: ErrorKind::Failure,
        message: format!(
            "{what} failed: {} {}{hint}",
            status.as_u16(),
            error_slug(body)
        ),
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: u64,
}

/// Exchange an enrollment secret for an agent token and save it. Returns the saved state and the
/// token lifetime in seconds. `control_plane` and `gateway` are raw URLs (validated here).
pub fn login(
    control_plane: &str,
    gateway: &str,
    enrollment_secret: &SecretString,
) -> Result<(State, u64)> {
    let control_plane = parse_endpoint(control_plane)?;
    let gateway = parse_endpoint(gateway)?;
    let mut req = Zeroizing::new(
        serde_json::to_vec(&json!({ "enrollment_secret": enrollment_secret.expose_secret() }))
            .map_err(|_| fail("cannot encode the request"))?,
    );
    let resp = send(
        "agent_token",
        client()?
            .post(format!("{control_plane}/v1/agent-tokens"))
            .header("content-type", "application/json")
            .header("x-amz-content-sha256", body_sha256(&req))
            .body(std::mem::take(&mut *req)),
    )?;
    let status = resp.status();
    let body = read_body(resp)?;
    if !status.is_success() {
        return Err(http_fail(status, &body, "login"));
    }
    let t: TokenResponse = serde_json::from_slice(&body)
        .map_err(|_| fail("login failed: unexpected response from the control plane"))?;
    let state = State {
        token: SecretString::from(t.access_token),
        expires_at: now_unix() + t.expires_in,
        control_plane_url: control_plane,
        gateway_url: gateway,
        conversation: started_in(),
    };
    state.save()?;
    Ok((state, t.expires_in))
}

/// `GET /v1/grants`, reduced to names, modes, hosts, expiries and current versions whatever the
/// server sent, and redacted for the token: `{"agent_id", "grants": [{secret_id, secret_name, mode,
/// expires_at, allowed_origin, current_version}]}` (`current_version` only when the gateway names it).
pub fn grants(st: &State) -> Result<Value> {
    let resp = send(
        "grants",
        client()?
            .get(format!("{}/v1/grants", st.gateway_url))
            .bearer_auth(st.token.expose_secret())
            .headers(st.said()),
    )?;
    let status = resp.status();
    let body = read_body(resp)?;
    if !status.is_success() {
        return Err(http_fail(status, &body, "grants"));
    }
    let v: Value = serde_json::from_slice(&body)
        .map_err(|_| fail("grants failed: unexpected response from the gateway"))?;
    let rows: Vec<Value> = v
        .get("grants")
        .and_then(|g| g.as_array())
        .map(|g| {
            g.iter()
                .map(|r| {
                    let mut row = json!({
                        "secret_id": r.get("secret_id"),
                        "secret_name": r.get("secret_name"),
                        "mode": r.get("mode"),
                        "expires_at": r.get("expires_at"),
                        "allowed_origin": r.get("allowed_origin"),
                    });
                    // A public id only (`sec_` and letters and digits): anything else is dropped.
                    if let Some(p) = r
                        .get("public_id")
                        .and_then(Value::as_str)
                        .filter(|p| public_secret_id(p))
                    {
                        row["public_id"] = p.into();
                    }
                    for name in ["project", "environment"] {
                        if let Some(n) = r.get(name).filter(|n| n.is_string()) {
                            row[name] = n.clone();
                        }
                    }
                    // A version number only: anything else the server put there is dropped.
                    if let Some(v) = r.get("current_version").and_then(Value::as_u64) {
                        row["current_version"] = v.into();
                    }
                    row
                })
                .collect()
        })
        .unwrap_or_default();
    let out = json!({ "agent_id": v.get("agent_id"), "grants": rows });
    // Round-trip through the redactor so the token can never appear in any field.
    let red = st.redactor();
    serde_json::from_str(&redact_str(&red, &out.to_string()))
        .map_err(|_| fail("grants failed: unexpected response from the gateway"))
}

/// A KMS key id as the console shows it (`kms_` and 14 to 32 letters and digits, as the gateway
/// takes it), or its older uuid.
pub fn kms_key_id(s: &str) -> bool {
    s.strip_prefix("kms_").map_or_else(
        || uuid_like(s).is_ok(),
        |rest| (14..=32).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_alphanumeric()),
    )
}

/// The KMS operations the gateway runs.
pub const KMS_OPERATIONS: [&str; 8] = [
    "encrypt",
    "decrypt",
    "re_encrypt",
    "generate_data_key",
    "sign",
    "verify",
    "generate_mac",
    "verify_mac",
];

/// `POST /v1/kms/keys/{key}/{operation}` with `body`, a JSON object of base64 fields as the
/// gateway takes them. Returns the gateway's JSON answer, which may hold a plaintext the agent
/// asked to decrypt: so only in a zeroizing buffer, with the agent's own token redacted from it.
pub fn kms_call(
    st: &State,
    key: &str,
    operation: &str,
    body: Zeroizing<Vec<u8>>,
) -> Result<Zeroizing<String>> {
    if !kms_key_id(key) {
        return Err(usage(
            "the key id must be the key's id from the console (kms_...)",
        ));
    }
    if !KMS_OPERATIONS.contains(&operation) {
        return Err(usage(
            "unknown operation: use encrypt, decrypt, re_encrypt, generate_data_key, sign, verify, generate_mac or verify_mac",
        ));
    }
    let mut req = body;
    let resp = send(
        "kms",
        client()?
            .post(format!("{}/v1/kms/keys/{key}/{operation}", st.gateway_url))
            .bearer_auth(st.token.expose_secret())
            .headers(st.said())
            .header("content-type", "application/json")
            .body(std::mem::take(&mut *req)),
    )?;
    let status = resp.status();
    let body = read_body(resp)?;
    if !status.is_success() {
        return Err(http_fail(status, &body, "kms"));
    }
    let unexpected = || fail("kms failed: unexpected response from the gateway");
    let text = std::str::from_utf8(&body).map_err(|_| unexpected())?;
    if serde_json::from_str::<serde::de::IgnoredAny>(text).is_err() {
        return Err(unexpected());
    }
    // The answer moves into the returned buffer without another copy.
    let mut redacted = Zeroizing::new(st.redactor().redact_all(text.as_bytes()));
    String::from_utf8(std::mem::take(&mut *redacted))
        .map(Zeroizing::new)
        .map_err(|_| unexpected())
}

/// What the gateway says to this agent's token, for `smith doctor`: the HTTP status of
/// `GET /v1/grants` and its error slug (empty on success). Never a body or a token.
pub fn gateway_access(st: &State) -> Result<(u16, String)> {
    let resp = send(
        "grants",
        client()?
            .get(format!("{}/v1/grants", st.gateway_url))
            .bearer_auth(st.token.expose_secret())
            .headers(st.said()),
    )?;
    let status = resp.status();
    let body = read_body(resp)?;
    let slug = if status.is_success() {
        String::new()
    } else {
        error_slug(&body)
    };
    Ok((status.as_u16(), slug))
}

/// Redact `s` with `r`, lossily as UTF-8.
pub fn redact_str(r: &Redactor, s: &str) -> String {
    String::from_utf8_lossy(&r.redact_all(s.as_bytes())).into_owned()
}

/// Upstream request body.
pub enum RelayBody {
    Text(String),
    Bytes(Vec<u8>),
}

/// One relayed upstream request. Carries no credential: the gateway injects it.
pub struct RelayRequest {
    pub secret_id: String,
    /// The gateway uses the newest when absent.
    pub version: Option<u32>,
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<RelayBody>,
}

/// The upstream response with this agent's token redacted (the gateway already redacted the vault
/// secret).
pub struct RelayOutput {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RelayOutput {
    /// `{"status", "headers", "body"}` (or `body_base64` for a non-UTF-8 body).
    pub fn to_json(&self) -> Value {
        let mut out = json!({ "status": self.status, "headers": self.headers });
        match std::str::from_utf8(&self.body) {
            Ok(s) => out["body"] = s.into(),
            Err(_) => out["body_base64"] = B64.encode(&self.body).into(),
        }
        out
    }
}

#[derive(Deserialize)]
struct RelayResp {
    status: u16,
    #[serde(default)]
    headers: Vec<(String, String)>,
    body: Option<String>,
    body_base64: Option<String>,
}

/// Refuse a caller-supplied credential header (`Authorization`, `Proxy-Authorization`,
/// `Cookie`).
pub fn reject_credential_headers(headers: &[(String, String)]) -> Result<()> {
    for (n, _) in headers {
        let n = n.trim();
        if CREDENTIAL_HEADERS.iter().any(|c| n.eq_ignore_ascii_case(c)) {
            return Err(usage(&format!(
                "header `{}` is not allowed: the gateway injects the credential",
                n.to_ascii_lowercase()
            )));
        }
    }
    Ok(())
}

/// `POST /v1/relay`. `req.secret_id` is validated as a UUID first.
pub fn relay(st: &State, req: RelayRequest) -> Result<RelayOutput> {
    let secret_id = uuid_like(&req.secret_id)?;
    let mut body = json!({
        "secret_id": secret_id,
        "method": req.method,
        "url": req.url,
        "headers": req.headers,
    });
    if let Some(version) = req.version {
        body["version"] = version.into();
    }
    match req.body {
        Some(RelayBody::Text(s)) => body["body"] = s.into(),
        Some(RelayBody::Bytes(b)) => match String::from_utf8(b) {
            Ok(s) => body["body"] = s.into(),
            Err(e) => body["body_base64"] = B64.encode(e.into_bytes()).into(),
        },
        None => {}
    }
    let resp = send(
        "relay",
        client()?
            .post(format!("{}/v1/relay", st.gateway_url))
            .bearer_auth(st.token.expose_secret())
            .headers(st.said())
            .header("content-type", "application/json")
            .body(body.to_string()),
    )?;
    let status = resp.status();
    let raw = read_body(resp)?;
    if !status.is_success() {
        return Err(http_fail(status, &raw, "relay"));
    }
    let r: RelayResp = serde_json::from_slice(&raw)
        .map_err(|_| fail("relay failed: unexpected response from the gateway"))?;
    let red = st.redactor();
    // The gateway already redacted the vault secret; this pass removes the agent's own token.
    let body = match (&r.body, &r.body_base64) {
        (Some(t), _) => red.redact_all(t.as_bytes()),
        (None, Some(b)) => red.redact_all(
            &B64.decode(b)
                .map_err(|_| fail("relay failed: unexpected response from the gateway"))?,
        ),
        (None, None) => Vec::new(),
    };
    let headers = r
        .headers
        .iter()
        .map(|(n, v)| (redact_str(&red, n), redact_str(&red, v)))
        .collect();
    Ok(RelayOutput {
        status: r.status,
        headers,
        body,
    })
}

/// `POST /v1/aws/credentials` (D2): short-lived STS credentials as the AWS CLI `credential_process`
/// document `{"Version":1,"AccessKeyId","SecretAccessKey","SessionToken","Expiration"}`.
///
/// The document is the credential: it is returned in a zeroizing buffer and never logged. The
/// response is parsed and re-serialized, so nothing else the server sent can reach the output.
/// Every failure is one fixed message: no status, slug, server or transport text.
pub fn aws_credentials(st: &State, duration_secs: Option<u32>) -> Result<Zeroizing<String>> {
    const DENIED: &str = "AWS credentials were not issued (not granted, token expired or gateway \
                          unavailable); run `smith doctor` to check";
    let body = match duration_secs {
        Some(d) => json!({ "duration_secs": d }),
        None => json!({}),
    };
    let resp = send(
        "aws_credentials",
        client()?
            .post(format!("{}/v1/aws/credentials", st.gateway_url))
            .bearer_auth(st.token.expose_secret())
            .headers(st.said())
            .header("content-type", "application/json")
            .body(body.to_string()),
    )
    .map_err(|_| fail(DENIED))?;
    if !resp.status().is_success() {
        return Err(fail(DENIED));
    }
    let raw = read_body(resp).map_err(|_| fail(DENIED))?;

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct In {
        version: u8,
        access_key_id: String,
        secret_access_key: String,
        session_token: String,
        expiration: String,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct Out<'a> {
        version: u8,
        access_key_id: &'a str,
        secret_access_key: &'a str,
        session_token: &'a str,
        expiration: &'a str,
    }
    let doc: In = serde_json::from_slice(&raw).map_err(|_| fail(DENIED))?;
    let held = Zeroizing::new((
        doc.access_key_id,
        doc.secret_access_key,
        doc.session_token,
        doc.expiration,
    ));
    let (k, sk, t, e) = &*held;
    if doc.version != 1 || [k, sk, t, e].iter().any(|v| v.is_empty()) {
        return Err(fail(DENIED));
    }
    serde_json::to_string(&Out {
        version: 1,
        access_key_id: k,
        secret_access_key: sk,
        session_token: t,
        expiration: e,
    })
    .map(Zeroizing::new)
    .map_err(|_| fail(DENIED))
}

/// A Google Cloud access token the gateway handed out. No `Debug`: it holds the token.
pub struct GoogleToken {
    /// Letters, digits and `-._~+/=` only.
    pub access_token: Zeroizing<String>,
    /// When it ends (Unix seconds, by this machine's clock).
    pub expires_at: u64,
    /// The service account it acts as.
    pub service_account: String,
}

/// `POST /v1/gcp/credentials`: a short-lived access token of a bound service account. `secret_id` is the cloud role's
/// internal id, needed when the agent can use more than one. A refusal says what to do next, as
/// for a relayed call, and nothing else the server sent gets out.
pub fn gcp_credentials(
    st: &State,
    secret_id: Option<&str>,
    duration_secs: Option<u32>,
) -> Result<GoogleToken> {
    const UNUSABLE: &str = "the gateway's answer holds no usable Google Cloud credentials; run `smith doctor` to check";
    let asked = now_unix();
    let resp = send(
        "gcp_credentials",
        client()?
            .post(format!("{}/v1/gcp/credentials", st.gateway_url))
            .bearer_auth(st.token.expose_secret())
            .headers(st.said())
            .header("content-type", "application/json")
            .body(json!({ "secret_id": secret_id, "duration_secs": duration_secs }).to_string()),
    )?;
    let status = resp.status();
    let raw = read_body(resp)?;
    if !status.is_success() {
        return Err(http_fail(status, &raw, "Google Cloud credentials"));
    }

    #[derive(Deserialize)]
    struct In {
        access_token: String,
        expires_in: u64,
        service_account: String,
    }
    let doc: In = serde_json::from_slice(&raw).map_err(|_| fail(UNUSABLE))?;
    let access_token = Zeroizing::new(doc.access_token);
    // Both go into a file and into HTTP answers, so nothing that would need escaping there.
    let plain = |s: &str, also: &[u8]| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || also.contains(&b))
    };
    if !plain(&access_token, b"-._~+/=") || !plain(&doc.service_account, b"-.@") {
        return Err(fail(UNUSABLE));
    }
    Ok(GoogleToken {
        access_token,
        expires_at: asked.saturating_add(doc.expires_in.min(3600)),
        service_account: doc.service_account,
    })
}

/// A server the agent may log in to over SSH. Nothing in it is secret.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SshServer {
    /// The internal id of its key.
    pub secret_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_id: Option<String>,
    /// The key's name.
    pub name: String,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
    pub host: String,
    pub port: u16,
    pub user: String,
    /// The server's public key, as `known_hosts` has it.
    pub host_key: String,
    /// The public half of the key that logs in.
    pub public_key: String,
}

/// `GET /v1/ssh/servers`: the servers the agent may log in to.
///
/// They end up in the arguments and the config file of `ssh`, so an answer with a host, a user or a key that could mean
/// something else there is refused whole.
pub fn ssh_servers(st: &State) -> Result<Vec<SshServer>> {
    const UNUSABLE: &str = "ssh servers failed: unexpected response from the gateway";
    let resp = send(
        "ssh_servers",
        client()?
            .get(format!("{}/v1/ssh/servers", st.gateway_url))
            .bearer_auth(st.token.expose_secret())
            .headers(st.said()),
    )?;
    let status = resp.status();
    let raw = read_body(resp)?;
    if !status.is_success() {
        return Err(http_fail(status, &raw, "ssh servers"));
    }

    #[derive(Deserialize)]
    struct In {
        servers: Vec<SshServer>,
    }
    let word = |s: &str| {
        !s.is_empty()
            && !s.starts_with('-')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b))
    };
    let key = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" -+/=".contains(&b))
    };
    let doc: In = serde_json::from_slice(&raw).map_err(|_| fail(UNUSABLE))?;
    let usable = doc.servers.iter().all(|s| {
        uuid_like(&s.secret_id).is_ok()
            && s.public_id.as_deref().is_none_or(public_secret_id)
            && word(&s.host)
            && !s.host.contains('@')
            && word(&s.user)
            && s.port != 0
            && key(&s.host_key)
            && key(&s.public_key)
            && ![Some(&s.name), s.project.as_ref(), s.environment.as_ref()]
                .into_iter()
                .flatten()
                .any(|t| t.chars().any(char::is_control))
    });
    if usable {
        Ok(doc.servers)
    } else {
        Err(fail(UNUSABLE))
    }
}

/// One login `ssh` asks to have signed, as it gave it.
pub struct SshLogin<'a> {
    pub secret_id: &'a str,
    /// The key of the server `ssh` reached, and that server's signature over the session.
    pub host_key: &'a [u8],
    pub session_id: &'a [u8],
    pub host_signature: &'a [u8],
    pub data: &'a [u8],
}

/// `POST /v1/ssh/sign`: the signature of one login, good for that session only. A refusal says what to do next.
pub fn ssh_sign(st: &State, login: &SshLogin<'_>) -> Result<Vec<u8>> {
    const UNUSABLE: &str = "ssh login failed: unexpected response from the gateway";
    let body = json!({
        "secret_id": login.secret_id,
        "host_key": B64.encode(login.host_key),
        "session_id": B64.encode(login.session_id),
        "host_signature": B64.encode(login.host_signature),
        "data": B64.encode(login.data),
    });
    let resp = send(
        "ssh_sign",
        client()?
            .post(format!("{}/v1/ssh/sign", st.gateway_url))
            .bearer_auth(st.token.expose_secret())
            .headers(st.said())
            .header("content-type", "application/json")
            .body(body.to_string()),
    )?;
    let status = resp.status();
    let raw = read_body(resp)?;
    if !status.is_success() {
        return Err(http_fail(status, &raw, "ssh login"));
    }

    #[derive(Deserialize)]
    struct In {
        signature: String,
    }
    serde_json::from_slice::<In>(&raw)
        .ok()
        .and_then(|a| B64.decode(a.signature).ok())
        .ok_or_else(|| fail(UNUSABLE))
}

/// A secret's public id: `sec_` and 1 to 32 ASCII letters and digits.
pub fn public_secret_id(s: &str) -> bool {
    s.strip_prefix("sec_").is_some_and(|rest| {
        (1..=32).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

/// Canonical hyphenated UUID, lowercased, or a usage error (the id is sent verbatim to the
/// gateway).
pub fn uuid_like(s: &str) -> Result<String> {
    let ok = s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        });
    if ok {
        Ok(s.to_ascii_lowercase())
    } else {
        Err(usage("secret id must be a UUID"))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_command_says_the_conversation_of_the_agent_that_runs_it() {
        let env = |name: &'static str, id: &'static str| {
            super::conversation(move |n| (n == name).then(|| id.to_owned()))
        };
        assert_eq!(env("CLAUDE_CODE_SESSION_ID", "c-1").as_deref(), Some("c-1"));
        assert_eq!(env("CODEX_SESSION_ID", "c-2").as_deref(), Some("c-2"));
        assert_eq!(env("CODEX_SESSION_ID", "a b"), None);
        assert_eq!(env("OTHER", "c-3"), None);

        let state = Server::json(vec![]).agent();
        assert!(state.said().is_empty());
        assert!(
            state
                .git_credential_lines()
                .starts_with("username=locksmith-agent\n")
        );
        let state = state.in_conversation(Some("c-1"));
        assert_eq!(state.said()["x-locksmith-conversation"], "c-1");
        assert!(
            state
                .git_credential_lines()
                .starts_with("username=conversation=c-1\n")
        );
        assert!(state.in_conversation(None).said().is_empty());
    }

    #[test]
    fn http_fail_403_hints() {
        let forbidden = reqwest::StatusCode::FORBIDDEN;
        let no_grant = super::http_fail(forbidden, br#"{"type":"no_grant"}"#, "relay");
        assert!(
            no_grant
                .message
                .contains("(not granted: ask an owner or admin"),
            "{}",
            no_grant.message
        );
        let relay = super::http_fail(forbidden, br#"{"type":"forbidden"}"#, "relay");
        assert!(
            relay.message.contains("host is the one bound"),
            "{}",
            relay.message
        );
        let internal = super::http_fail(forbidden, br#"{"error":"denied_address"}"#, "relay");
        assert!(
            internal.message.contains("LOCKSMITH_INTERNAL_HOSTS"),
            "{}",
            internal.message
        );
        let prod = super::http_fail(forbidden, br#"{"error":"binding_required"}"#, "relay");
        assert!(
            prod.message.contains("production environment"),
            "{}",
            prod.message
        );
        let blocked = super::http_fail(forbidden, br#"{"error":"agent_blocked"}"#, "grants");
        assert!(
            blocked.message.contains("an admin blocked this agent"),
            "{}",
            blocked.message
        );
        assert!(relay.message.contains("Bindings page"), "{}", relay.message);
        let removed = super::http_fail(forbidden, br#"{"error":"member_removed"}"#, "grants");
        assert!(
            removed
                .message
                .contains("no longer a member of this workspace"),
            "{}",
            removed.message
        );
        let suspended = super::http_fail(forbidden, br#"{"error":"account_suspended"}"#, "grants");
        assert!(
            suspended.message.contains("is suspended"),
            "{}",
            suspended.message
        );
        let deleted = super::http_fail(forbidden, br#"{"error":"workspace_deleted"}"#, "grants");
        assert!(
            deleted.message.contains("workspace was deleted"),
            "{}",
            deleted.message
        );
        // A hold reads the same on sign-in (`423`) and on every gateway call (`403`).
        let relay_held = super::http_fail(forbidden, br#"{"error":"workspace_held"}"#, "grants");
        assert_eq!(
            relay_held.message,
            format!(
                "grants refused: {} (403 workspace_held)",
                super::WORKSPACE_HELD
            )
        );
        let held = super::http_fail(
            reqwest::StatusCode::LOCKED,
            br#"{"type":"urn:locksmith:problem:workspace-held","title":"Workspace activity paused","detail":"DETAIL_CANARY"}"#,
            "login",
        );
        assert!(
            held.message
                .starts_with("login refused: this workspace is paused"),
            "{}",
            held.message
        );
        assert!(!held.message.contains("DETAIL_CANARY"), "{}", held.message);
        let grants = super::http_fail(forbidden, br#"{"type":"forbidden"}"#, "grants");
        assert!(grants.message.ends_with("(refused)"), "{}", grants.message);
        assert!(!grants.message.contains("host"), "{}", grants.message);
    }

    use super::*;

    #[test]
    fn a_body_hash_is_the_hex_sha256_cloudfront_checks() {
        assert_eq!(
            body_sha256(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            body_sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn endpoint_rules() {
        assert!(parse_endpoint("https://gw.example.com/").is_ok());
        assert!(parse_endpoint("http://127.0.0.1:8080").is_ok());
        assert!(parse_endpoint("http://localhost:8080").is_ok());
        assert!(parse_endpoint("http://gw.example.com").is_err());
        assert!(parse_endpoint("https://u:p@gw.example.com").is_err());
        assert!(parse_endpoint("https://gw.example.com/?x=1").is_err());
        assert!(parse_endpoint("ftp://gw.example.com").is_err());
        assert_eq!(
            parse_endpoint("https://gw.example.com/").ok().as_deref(),
            Some("https://gw.example.com")
        );
    }

    #[test]
    fn error_slug_is_fixed_vocabulary() {
        assert_eq!(
            error_slug(br#"{"error":"no_grant","request_id":"x"}"#),
            "no_grant"
        );
        assert_eq!(
            error_slug(br#"{"error":"has spaces and lse_SECRET"}"#),
            "unknown"
        );
        assert_eq!(error_slug(b"not json lse_SECRET"), "unknown");
    }

    #[test]
    fn uuid_validation() {
        assert!(uuid_like("0191a3b2-7c1e-7a3f-8b2d-5e6f7a8b9c0d").is_ok());
        assert_eq!(uuid_like("nope").unwrap_err().kind, ErrorKind::Usage);
    }

    #[test]
    fn credential_headers_are_refused() {
        let h = |n: &str| vec![(n.to_owned(), "x".to_owned())];
        for n in ["Authorization", "COOKIE", " proxy-authorization "] {
            let e = reject_credential_headers(&h(n)).unwrap_err();
            assert_eq!(e.kind, ErrorKind::Usage);
            assert!(e.message.contains("not allowed"), "{}", e.message);
        }
        assert!(reject_credential_headers(&h("x-api-version")).is_ok());
    }

    #[test]
    fn relay_output_json_falls_back_to_base64() {
        let o = RelayOutput {
            status: 200,
            headers: vec![],
            body: vec![0xff, 0x00],
        };
        let v = o.to_json();
        assert!(v.get("body").is_none());
        assert_eq!(v["body_base64"], "/wA=");
    }

    const TOKEN: &str = "eyJhbGciOi.TOKEN_CANARY_0123456789.SIGNATURE_CANARY";
    const SECRET_ID: &str = "0191a3b2-7c1e-7a3f-8b2d-5e6f7a8b9c0d";
    const KMS_KEY: &str = "kms_abcdefghijklmn";

    /// A server that gives each request the next of `answers` (status, extra header lines, body), and its address.
    /// `requests()` returns what it was sent, whole.
    pub(crate) struct Server {
        pub(crate) url: String,
        heard: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl Server {
        pub(crate) fn new(answers: Vec<(u16, &'static str, Vec<u8>)>) -> Self {
            use std::io::{BufRead as _, BufReader};
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let heard = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let log = heard.clone();
            std::thread::spawn(move || {
                for (status, headers, body) in answers {
                    let (mut sock, _) = listener.accept().unwrap();
                    let mut reader = BufReader::new(sock.try_clone().unwrap());
                    let (mut request, mut len) = (String::new(), 0);
                    loop {
                        let mut line = String::new();
                        reader.read_line(&mut line).unwrap();
                        if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
                            len = n.trim().parse().unwrap();
                        }
                        request.push_str(&line);
                        if line == "\r\n" {
                            break;
                        }
                    }
                    let mut sent = vec![0u8; len];
                    reader.read_exact(&mut sent).unwrap();
                    request.push_str(&String::from_utf8_lossy(&sent));
                    log.lock().unwrap().push(request);
                    let head = format!(
                        "HTTP/1.1 {status} X\r\nconnection: close\r\ncontent-length: {}\r\n{headers}\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(head.as_bytes());
                    let _ = sock.write_all(&body);
                }
            });
            Self { url, heard }
        }

        pub(crate) fn json(answers: Vec<(u16, Value)>) -> Self {
            Self::new(
                answers
                    .into_iter()
                    .map(|(s, v)| (s, "", v.to_string().into_bytes()))
                    .collect(),
            )
        }

        pub(crate) fn requests(&self) -> Vec<String> {
            self.heard.lock().unwrap().clone()
        }

        /// An agent signed in to this server.
        pub(crate) fn agent(&self) -> State {
            State {
                token: SecretString::from(TOKEN),
                expires_at: now_unix() + 900,
                control_plane_url: self.url.clone(),
                gateway_url: self.url.clone(),
                conversation: None,
            }
        }
    }

    fn relay_of(body: Option<RelayBody>) -> RelayRequest {
        RelayRequest {
            secret_id: SECRET_ID.into(),
            version: Some(1),
            method: "POST".into(),
            url: "https://api.example.com/".into(),
            headers: vec![],
            body,
        }
    }

    fn message<T>(r: Result<T>) -> String {
        r.err().unwrap().message
    }

    #[test]
    fn binary_bodies_cross_the_relay_whole_and_the_agents_token_does_not() {
        let echo = [b"\xff\x00 ", TOKEN.as_bytes()].concat();
        let s = Server::json(vec![
            (
                200,
                json!({"status": 200, "body_base64": B64.encode(&echo)}),
            ),
            (200, json!({"status": 204})),
        ]);
        let st = s.agent();
        let out = relay(&st, relay_of(Some(RelayBody::Bytes(vec![0xff, 0x00])))).unwrap();
        assert!(out.body.starts_with(b"\xff\x00 "));
        assert!(!String::from_utf8_lossy(&out.body).contains("CANARY"));
        let empty = relay(&st, relay_of(Some(RelayBody::Bytes(b"text".to_vec())))).unwrap();
        assert_eq!((empty.status, empty.body.len()), (204, 0));
        let sent = s.requests();
        assert!(sent[0].contains(r#""body_base64":"/wA=""#), "{}", sent[0]);
        assert!(sent[1].contains(r#""body":"text""#), "{}", sent[1]);
    }

    #[test]
    fn an_answer_that_is_not_the_gateways_is_refused_without_repeating_it() {
        let odd = || (200, "", b"<html>CANARY</html>".to_vec());
        let bad_base64 = json!({"status": 200, "body_base64": "CANARY!"});
        let s = Server::new(vec![
            odd(),
            odd(),
            odd(),
            odd(),
            (200, "", bad_base64.to_string().into_bytes()),
        ]);
        let st = s.agent();
        for m in [
            message(relay(&st, relay_of(None))),
            message(grants(&st)),
            message(kms_call(&st, KMS_KEY, "sign", Zeroizing::new(vec![]))),
            message(aws_credentials(&st, Some(900))),
            message(relay(&st, relay_of(None))),
        ] {
            assert!(!m.contains("CANARY"), "{m}");
            assert!(
                m.contains("unexpected response") || m.contains("smith doctor"),
                "{m}"
            );
        }
        let huge = Server::new(vec![(200, "", vec![b' '; MAX_RESPONSE as usize + 1])]);
        assert_eq!(
            message(grants(&huge.agent())),
            "the server response is too large"
        );
    }

    /// Each refusal tells the agent what to do next, because the agent repeats it to a person.
    #[test]
    fn a_refused_call_says_what_to_do_next() {
        for (status, slug, says) in [
            (401, "invalid_token", "not accepted"),
            (403, "agents_paused", "resume agents"),
            (
                403,
                "approval_required",
                "send it again once it is approved",
            ),
            (403, "approval_denied", "a person denied this call"),
            (403, "limit_denied", "do not allow this method or path"),
            (429, "approvals_busy", "already wait for an approval"),
            (429, "rate_limited", "wait a moment"),
            (502, "secret_too_short", "shorter than 8 characters"),
            (502, "secret_unusable", "check its value and its binding"),
            (502, "response_withheld", "could not be made safe to show"),
            (500, "internal", "relay failed: 500 internal"),
        ] {
            let s = Server::json(vec![(status, json!({"error": slug, "detail": "CANARY"}))]);
            let m = message(relay(&s.agent(), relay_of(None)));
            assert!(m.contains(says) && m.contains(slug), "{slug}: {m}");
            assert!(!m.contains("CANARY"), "{m}");
        }
    }

    #[test]
    fn google_credentials_come_out_whole_or_with_what_to_do_next() {
        let answer = |token: &str, account: &str| json!({ "access_token": token, "expires_in": 900, "service_account": account });
        let s = Server::json(vec![(
            200,
            answer("ya29.a-b_c", "a@b.iam.gserviceaccount.com"),
        )]);
        let t = gcp_credentials(&s.agent(), Some("id"), Some(900)).unwrap();
        assert_eq!(t.access_token.as_str(), "ya29.a-b_c");
        assert!((895..=900).contains(&(t.expires_at - now_unix())));

        // Nothing that would break out of a file, a header or a JSON string.
        for bad in [
            answer("ya29\"", "a@b.example"),
            answer("ya29\nx", "a@b.example"),
            answer("", "a@b.example"),
            answer("ya29", "a@b\r\nX: y"),
            json!({ "error": "CANARY" }),
        ] {
            let s = Server::json(vec![(200, bad)]);
            let m = message(gcp_credentials(&s.agent(), None, None));
            assert!(m.contains("smith doctor") && !m.contains("CANARY"), "{m}");
        }

        for (status, slug, says) in [
            (403, "approval_required", "once it is approved"),
            (403, "vend_disabled", "Bindings page"),
            (403, "grant_not_enforceable", "smith relay"),
            (403, "access_ends_soon", "more time"),
            (400, "binding_ambiguous", "--secret-id"),
            (403, "no_grant", "smith grants"),
        ] {
            let s = Server::json(vec![(status, json!({"error": slug, "detail": "CANARY"}))]);
            let m = message(gcp_credentials(&s.agent(), None, None));
            assert!(m.contains(says) && m.contains(slug), "{slug}: {m}");
            assert!(!m.contains("CANARY"), "{m}");
        }
    }

    #[test]
    fn a_kms_call_is_checked_here_and_answered_without_the_agents_token() {
        let s = Server::json(vec![
            (200, json!({"plaintext": "aGk=", "note": TOKEN})),
            (403, json!({"error": "denied"})),
            (404, json!({"error": "key_not_found"})),
        ]);
        let st = s.agent();
        let call = |key: &str, op: &str| {
            kms_call(
                &st,
                key,
                op,
                Zeroizing::new(br#"{"ciphertext":"eA=="}"#.to_vec()),
            )
        };
        for (key, op) in [
            ("../grants", "sign"),
            ("kms_short", "sign"),
            (KMS_KEY, "delete"),
        ] {
            assert_eq!(
                call(key, op).err().unwrap().kind,
                ErrorKind::Usage,
                "{key} {op}"
            );
        }
        let v: Value = serde_json::from_str(&call(KMS_KEY, "decrypt").unwrap()).unwrap();
        assert_eq!(v["plaintext"], "aGk=");
        assert!(!v.to_string().contains("CANARY"), "{v}");
        assert!(message(call(SECRET_ID, "sign")).contains("has a grant on the key"));
        assert!(message(call(KMS_KEY, "sign")).contains("no such key"));
        let sent = s.requests();
        assert_eq!(sent.len(), 3, "a refused argument reaches nobody");
        assert!(sent[0].starts_with(&format!("POST /v1/kms/keys/{KMS_KEY}/decrypt ")));
        assert!(sent[0].ends_with(r#"{"ciphertext":"eA=="}"#));
    }

    #[test]
    fn grants_keep_only_what_an_agent_may_see() {
        let s = Server::json(vec![(
            200,
            json!({"agent_id": "a", "grants": [
                {"secret_id": SECRET_ID, "secret_name": "K", "mode": "relay", "value": "CANARY",
                 "public_id": "sec_abcdefghijklmn", "current_version": 3},
                {"secret_id": SECRET_ID, "public_id": "CANARY<b>", "current_version": "CANARY"},
            ]}),
        )]);
        let v = grants(&s.agent()).unwrap();
        assert_eq!(v["grants"][0]["public_id"], "sec_abcdefghijklmn");
        assert_eq!(v["grants"][0]["current_version"], 3);
        assert!(!v.to_string().contains("CANARY"), "{v}");
    }

    #[test]
    fn the_doctor_learns_the_status_and_slug_only() {
        let s = Server::json(vec![
            (200, json!({"grants": []})),
            (403, json!({"error": "agents_paused", "detail": "CANARY"})),
        ]);
        let st = s.agent();
        assert_eq!(gateway_access(&st).unwrap(), (200, String::new()));
        assert_eq!(gateway_access(&st).unwrap(), (403, "agents_paused".into()));
    }

    #[test]
    fn a_gateway_that_is_not_there_is_named_as_that() {
        let mut st = Server::json(vec![]).agent();
        st.gateway_url = "http://127.0.0.1:1".into();
        assert_eq!(message(grants(&st)), "cannot connect to the server");
        assert!(message(aws_credentials(&st, None)).contains("smith doctor"));
    }
}
