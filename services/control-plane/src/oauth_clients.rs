//! OAuth 2.1 clients of the agent sign-in (change c1-connect-agent): any MCP client (Claude
//! Code, the Claude app, Cursor...) registers itself (RFC 7591) and signs its agent in through
//! the console, with no setup by anyone.
//!
//! A client is public (no secret) and is not stored: its id carries its name and redirect
//! URIs, so a client id is only a self-description. That is safe because anyone may register
//! any public client anyway; what protects the person is the console's Allow page (it names the
//! client and where it sends the person back) and PKCE.
//!
//! Also here: the one-time authorization code (kept only as its SHA-256) and the PKCE check.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

use crate::agent_profile::clean;
use crate::problem::ApiError;

const CLIENT_PREFIX: &str = "lsc_";
const CODE_PREFIX: &str = "lsac_";
const MAX_CLIENT_ID: usize = 4096;
const MAX_REDIRECT_URI: usize = 2048;
const MAX_STATE: usize = 1024;
const MAX_URIS: usize = 8;
const MAX_URI: usize = 512;
const MAX_NAME: usize = 64;
const DEFAULT_NAME: &str = "MCP client";
const LOOPBACK: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// Schemes that are never an app's sign-in return address: they run code, read files or reach
/// the network without TLS. Every other non-http scheme is a native app's private-use scheme
/// (RFC 8252 section 7.1), such as Cursor's `cursor://anysphere.cursor-mcp/oauth/callback`.
const NOT_AN_APP: [&str; 15] = [
    "javascript",
    "vbscript",
    "data",
    "blob",
    "file",
    "about",
    "filesystem",
    "view-source",
    "ws",
    "wss",
    "ftp",
    "mailto",
    "tel",
    "sms",
    "intent",
];

/// A client as it registered itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthClient {
    pub name: String,
    pub redirect_uris: Vec<String>,
    /// RFC 7591 `client_uri`, `software_id` and `software_version`, when the client sent them.
    pub uri: Option<String>,
    pub software_id: Option<String>,
    pub software_version: Option<String>,
}

/// Why a registration was refused (RFC 7591 section 3.2.2 codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistrationError {
    pub code: &'static str,
    pub description: &'static str,
}

const BAD_URI: &str = "invalid_redirect_uri";
const BAD_METADATA: &str = "invalid_client_metadata";

fn refused(code: &'static str, description: &'static str) -> RegistrationError {
    RegistrationError { code, description }
}

/// What a client id carries. Short keys: the id travels in every authorization request.
#[derive(Serialize, Deserialize)]
struct Packed {
    n: Value,
    r: Value,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    u: Value,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    s: Value,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    v: Value,
}

fn loopback(u: &Url) -> bool {
    u.host_str().is_some_and(|h| LOOPBACK.contains(&h))
}

/// A redirect URI a public client may use: https anywhere, http on a loopback host (RFC 8252
/// section 7.3), or a native app's private-use scheme (section 7.1). The Connect page names
/// where the person is sent back.
fn redirect_uri(raw: &str) -> Option<Url> {
    if raw.len() > MAX_URI {
        return None;
    }
    let u = Url::parse(raw).ok()?;
    if u.fragment().is_some_and(|f| !f.is_empty())
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return None;
    }
    let ok = match u.scheme() {
        "https" => true,
        "http" => loopback(&u),
        other => !NOT_AN_APP.contains(&other),
    };
    ok.then_some(u)
}

fn valid_redirect(v: &Value) -> bool {
    v.as_str().is_some_and(|s| redirect_uri(s).is_some())
}

/// An optional printable registration field, capped; `None` when missing or not a string.
fn optional_text(raw: &Value, max: usize) -> Option<String> {
    clean(raw.as_str()?, max)
}

/// `client_uri` when it is an https URL.
fn client_uri(raw: &Value) -> Option<String> {
    let v = optional_text(raw, MAX_URI)?;
    Url::parse(&v)
        .is_ok_and(|u| u.scheme() == "https")
        .then_some(v)
}

/// A printable client name; a missing one is "MCP client". Printable characters only, with
/// spaces collapsed: the name is shown on the Allow page and names the agent.
fn client_name(raw: &Value) -> Result<String, RegistrationError> {
    match raw {
        Value::Null => Ok(DEFAULT_NAME.to_owned()),
        Value::String(s) => Ok(clean(s, MAX_NAME).unwrap_or_else(|| DEFAULT_NAME.to_owned())),
        _ => Err(refused(BAD_METADATA, "client_name must be a string")),
    }
}

/// RFC 7591 registration: checks the metadata and makes the client id.
pub fn register(body: &Value) -> Result<(String, OAuthClient), RegistrationError> {
    let field = |name: &str| body.get(name).unwrap_or(&Value::Null);
    let uris = field("redirect_uris")
        .as_array()
        .filter(|u| (1..=MAX_URIS).contains(&u.len()))
        .ok_or(refused(BAD_URI, "redirect_uris must list 1 to 8 URIs"))?;
    if !uris.iter().all(valid_redirect) {
        return Err(refused(
            BAD_URI,
            "each redirect URI must be https, http on a loopback host, or an app's own scheme",
        ));
    }
    let auth = field("token_endpoint_auth_method");
    if !auth.is_null() && auth != "none" {
        return Err(refused(
            BAD_METADATA,
            "only public clients (token_endpoint_auth_method none)",
        ));
    }
    let mut redirect_uris: Vec<String> = Vec::with_capacity(uris.len());
    for uri in uris.iter().filter_map(Value::as_str) {
        if !redirect_uris.iter().any(|seen| seen == uri) {
            redirect_uris.push(uri.to_owned());
        }
    }
    let client = OAuthClient {
        name: client_name(field("client_name"))?,
        redirect_uris,
        uri: client_uri(field("client_uri")),
        software_id: optional_text(field("software_id"), 200),
        software_version: optional_text(field("software_version"), 64),
    };
    Ok((encode(&client), client))
}

fn encode(c: &OAuthClient) -> String {
    let text = |v: &Option<String>| v.clone().map_or(Value::Null, Value::String);
    let packed = Packed {
        n: Value::String(c.name.clone()),
        r: Value::from(c.redirect_uris.clone()),
        u: text(&c.uri),
        s: text(&c.software_id),
        v: text(&c.software_version),
    };
    // A struct of strings always serializes.
    let json = serde_json::to_vec(&packed).unwrap_or_default();
    format!("{CLIENT_PREFIX}{}", URL_SAFE_NO_PAD.encode(json))
}

/// The client a client id describes, or `None` when it is not one this server made.
pub fn decode(client_id: &str) -> Option<OAuthClient> {
    if client_id.len() > MAX_CLIENT_ID {
        return None;
    }
    let body = client_id.strip_prefix(CLIENT_PREFIX)?.trim_end_matches('=');
    let packed: Packed = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).ok()?).ok()?;
    let uris = packed
        .r
        .as_array()
        .filter(|u| (1..=MAX_URIS).contains(&u.len()) && u.iter().all(valid_redirect))?;
    if !packed.n.is_string() {
        return None;
    }
    Some(OAuthClient {
        name: client_name(&packed.n).ok()?,
        redirect_uris: uris
            .iter()
            .filter_map(|u| u.as_str().map(str::to_owned))
            .collect(),
        uri: client_uri(&packed.u),
        software_id: optional_text(&packed.s, 200),
        software_version: optional_text(&packed.v, 64),
    })
}

/// Whether `uri` is one of the client's redirect URIs: exact, except that a loopback URI may
/// use any port (RFC 8252 section 7.3: native apps listen on an ephemeral port).
pub fn redirect_allowed(client: &OAuthClient, uri: &str) -> bool {
    let Some(u) = redirect_uri(uri) else {
        return false;
    };
    client.redirect_uris.iter().any(|registered| {
        if registered == uri {
            return true;
        }
        let Ok(reg) = Url::parse(registered) else {
            return false;
        };
        loopback(&reg)
            && loopback(&u)
            && reg.scheme() == u.scheme()
            && reg.host_str() == u.host_str()
            && reg.path() == u.path()
            && reg.query().unwrap_or("") == u.query().unwrap_or("")
    })
}

/// What an app sends to have a person sign in, for either approval page.
pub struct SignInRequest<'a> {
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub code_challenge: &'a str,
    pub code_challenge_method: Option<&'a str>,
    pub state: Option<&'a str>,
}

/// The client that asks and where its answer goes, or a `400` for a request it may not make.
pub fn check_request(r: &SignInRequest<'_>) -> Result<(OAuthClient, Url), ApiError> {
    let unregistered = || ApiError::validation("redirect_uri is not registered for this client");
    let client = decode(r.client_id).ok_or_else(|| ApiError::validation("unknown client"))?;
    if r.redirect_uri.len() > MAX_REDIRECT_URI || !redirect_allowed(&client, r.redirect_uri) {
        return Err(unregistered());
    }
    let redirect = Url::parse(r.redirect_uri).map_err(|_| unregistered())?;
    if r.code_challenge_method.unwrap_or("S256") != "S256" || !is_challenge(r.code_challenge) {
        return Err(ApiError::validation("a S256 code_challenge is required"));
    }
    if r.state.is_some_and(|s| s.len() > MAX_STATE) {
        return Err(ApiError::validation("state is too long"));
    }
    Ok((client, redirect))
}

/// The client's redirect URI with the code, the state and the issuer (RFC 9207).
pub fn redirect_back(
    mut back: Url,
    code: &SecretString,
    state: Option<&str>,
    issuer: &str,
) -> String {
    let kept: Vec<(String, String)> = back
        .query_pairs()
        .filter(|(name, _)| !matches!(name.as_ref(), "code" | "state" | "iss"))
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    {
        let mut query = back.query_pairs_mut();
        query.clear().extend_pairs(kept);
        query.append_pair("code", code.expose_secret());
        if let Some(state) = state {
            query.append_pair("state", state);
        }
        query.append_pair("iss", issuer);
    }
    back.into()
}

/// SHA-256 of `s` as lower-case hex: what `agent_oauth_codes.code_hash` holds.
pub fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

/// A new authorization code, `lsac_` + base64url(org id (16 bytes) || random (32 bytes)), and
/// the hash to store. `None` when the random source fails. The code is a bearer credential for
/// 60 seconds: it is never logged or stored.
pub fn new_code(org_id: Uuid) -> Option<(SecretString, String)> {
    let random = ls_crypto::SecretKey32::random().ok()?;
    let mut raw = zeroize::Zeroizing::new(Vec::with_capacity(48));
    raw.extend_from_slice(org_id.as_bytes());
    raw.extend_from_slice(random.expose());
    let code = format!("{CODE_PREFIX}{}", URL_SAFE_NO_PAD.encode(raw.as_slice()));
    let hash = sha256_hex(&code);
    Some((SecretString::from(code), hash))
}

/// The org a code was made in (routing only: not secret), or `None` for a malformed code.
pub fn code_org(code: &str) -> Option<Uuid> {
    if code.len() > 128 {
        return None;
    }
    let raw = URL_SAFE_NO_PAD
        .decode(code.strip_prefix(CODE_PREFIX)?)
        .ok()?;
    if raw.len() != 48 {
        return None;
    }
    Uuid::from_slice(&raw[..16]).ok()
}

/// An S256 code challenge: base64url of a SHA-256, 43 characters.
pub fn is_challenge(s: &str) -> bool {
    s.len() == 43 && s.bytes().all(url_safe)
}

fn url_safe(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// RFC 7636 S256: the verifier is 43 to 128 unreserved characters and hashes to the challenge.
pub fn pkce_matches(verifier: &str, challenge: &str) -> bool {
    let unreserved = |b: u8| url_safe(b) || b == b'.' || b == b'~';
    if !(43..=128).contains(&verifier.len()) || !verifier.bytes().all(unreserved) {
        return false;
    }
    let got = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    got.as_bytes().ct_eq(challenge.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;
    use serde_json::json;

    use super::*;

    fn client(name: &str, uris: &[&str]) -> OAuthClient {
        OAuthClient {
            name: name.to_owned(),
            redirect_uris: uris.iter().map(|u| (*u).to_owned()).collect(),
            uri: None,
            software_id: None,
            software_version: None,
        }
    }

    #[test]
    fn a_client_id_carries_the_name_and_redirect_uris() {
        let (id, _) = register(&json!({
            "client_name": "Claude\u{0} Code ",
            "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
        }))
        .unwrap();
        assert_eq!(
            decode(&id).unwrap(),
            client("Claude Code", &["https://claude.ai/api/mcp/auth_callback"])
        );

        let (id, _) = register(&json!({
            "client_name": "Cursor",
            "redirect_uris": ["cursor://anysphere.cursor-mcp/oauth/callback"],
            "client_uri": "https://cursor.com",
            "software_id": "cursor\u{7}",
            "software_version": "2.1.0",
        }))
        .unwrap();
        let full = decode(&id).unwrap();
        assert_eq!(full.name, "Cursor");
        assert_eq!(full.uri.as_deref(), Some("https://cursor.com"));
        assert_eq!(full.software_id.as_deref(), Some("cursor"));
        assert_eq!(full.software_version.as_deref(), Some("2.1.0"));

        // A client_uri that is not https is dropped, not refused.
        let (_, c) = register(&json!({
            "redirect_uris": ["https://x.example/cb"],
            "client_uri": "javascript:alert(1)",
        }))
        .unwrap();
        assert_eq!(c.uri, None);
        assert_eq!(decode("lsc_bm9wZQ"), None);
        assert_eq!(decode("someone-else"), None);
    }

    /// An id the NestJS API made (`JSON.stringify` of `{n, r}` as base64url) still names its
    /// client: MCP clients keep the id they registered with.
    #[test]
    fn reads_a_client_id_made_before_the_port() {
        let json = r#"{"n":"Claude Code","r":["http://localhost/callback"]}"#;
        let id = format!("lsc_{}", URL_SAFE_NO_PAD.encode(json));
        assert_eq!(
            decode(&id).unwrap(),
            client("Claude Code", &["http://localhost/callback"])
        );
        let (again, _) = register(&json!({
            "client_name": "Claude Code",
            "redirect_uris": ["http://localhost/callback"],
        }))
        .unwrap();
        assert_eq!(again, id);
    }

    #[test]
    fn refuses_unsafe_redirects_and_confidential_clients() {
        let register_one = |uri: &str| register(&json!({ "redirect_uris": [uri] }));
        for bad in [
            "http://evil.example/cb",
            "https://x.example/cb#frag",
            "https://user@x.example/cb",
            "javascript:alert(1)",
            "data:text/html,x",
            "file:///etc/passwd",
            "ws://x.example/cb",
            "not a url",
        ] {
            assert_eq!(register_one(bad).unwrap_err().code, BAD_URI, "{bad}");
        }
        // A native app's own scheme (RFC 8252 section 7.1), as Cursor registers.
        let (_, c) = register_one("cursor://anysphere.cursor-mcp/oauth/callback").unwrap();
        assert_eq!(
            c.redirect_uris,
            ["cursor://anysphere.cursor-mcp/oauth/callback"]
        );
        let (_, c) = register_one("http://127.0.0.1:9999/cb").unwrap();
        assert_eq!(c.name, "MCP client");

        for body in [
            json!({ "redirect_uris": [] }),
            json!({}),
            json!("text"),
            json!(null),
        ] {
            assert_eq!(register(&body).unwrap_err().code, BAD_URI);
        }
        let nine: Vec<_> = (0..9).map(|n| format!("https://x.example/{n}")).collect();
        assert_eq!(
            register(&json!({ "redirect_uris": nine }))
                .unwrap_err()
                .code,
            BAD_URI
        );
        let confidential = json!({
            "redirect_uris": ["https://x.example/cb"],
            "token_endpoint_auth_method": "client_secret_basic",
        });
        assert_eq!(register(&confidential).unwrap_err().code, BAD_METADATA);
        let named = json!({ "redirect_uris": ["https://x.example/cb"], "client_name": 7 });
        assert_eq!(register(&named).unwrap_err().code, BAD_METADATA);
    }

    #[test]
    fn a_loopback_redirect_matches_on_any_port_and_everything_else_exactly() {
        let c = client(
            "x",
            &["http://localhost/callback", "https://app.example/cb"],
        );
        assert!(redirect_allowed(&c, "http://localhost:61234/callback"));
        assert!(!redirect_allowed(&c, "http://localhost:61234/other"));
        assert!(!redirect_allowed(&c, "http://127.0.0.1:61234/callback"));
        assert!(redirect_allowed(&c, "https://app.example/cb"));
        assert!(!redirect_allowed(&c, "https://app.example/cb?x=1"));
        assert!(!redirect_allowed(&c, "https://app.example:8443/cb"));
    }

    #[test]
    fn a_code_routes_to_its_org_and_pkce_is_s256() {
        let org: Uuid = "0190f0e0-0000-7000-8000-000000000001".parse().unwrap();
        let (code, hash) = new_code(org).unwrap();
        assert_eq!(code_org(code.expose_secret()), Some(org));
        assert_eq!(hash, sha256_hex(code.expose_secret()));
        assert_eq!(hash.len(), 64);
        assert_eq!(code_org("lsac_short"), None);
        assert_eq!(code_org("lsac_garbage"), None);
        assert_eq!(code_org("other"), None);

        // RFC 7636 appendix B.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(is_challenge(challenge));
        assert!(pkce_matches(verifier, challenge));
        assert!(!pkce_matches(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXl",
            challenge
        ));
        assert!(!pkce_matches("short", challenge));
        assert!(!is_challenge("too-short"));
    }
}
