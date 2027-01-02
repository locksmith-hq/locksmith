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

mod cloud;
mod http;
mod relay;
mod state;

pub use cloud::*;
pub use http::*;
pub use relay::*;
pub use state::*;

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
mod tests;
