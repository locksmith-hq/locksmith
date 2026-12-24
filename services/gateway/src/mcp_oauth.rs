//! Where users sign in to an MCP server, and how Locksmith is known there: discovery and client registration, as the
//! MCP authorization spec asks of a client (2025-11-25, and the older servers that only follow 2025-03-26).
//!
//! 1. The server is asked once without a credential. Its `401` may name its protected resource metadata (RFC 9728)
//!    and the scopes it wants; without that, the metadata is looked for at the well-known addresses.
//! 2. The metadata names the server's authorization server, whose own metadata (RFC 8414, or OpenID Connect
//!    discovery) names its endpoints. A server with no resource metadata is its own authorization server.
//! 3. Locksmith registers there by itself (RFC 7591), or shows the client metadata document this gateway serves at
//!    [`CLIENT_PATH`]. A server that takes neither needs the install's own app at the vendor ([`crate::mcp_apps`])
//!    or a client an admin registered by hand (`needs_client`).
//!
//! What a server says is never trusted further than this: every address is `https` and public (the HTTP client checks
//! each address it connects to; an IP address in a URL is checked here), no redirect is followed, answers are small,
//! the resource must cover the server asked about, the issuer must be the one looked for, and an authorization server
//! without PKCE `S256` is refused. Every failure is a short code; nothing the server wrote is logged or shown.

use std::net::IpAddr;

use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, WWW_AUTHENTICATE};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use url::{Host, Url};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::egress::address_allowed;
use crate::oauth_broker::App;

/// The provider name of an MCP server's sign-in in the control plane's flows.
pub const PROVIDER: &str = "mcp";
/// The gateway's own client metadata document, relative to its public address.
pub const CLIENT_PATH: &str = "/oauth/client.json";
/// Largest metadata or registration answer read.
const MAX_ANSWER: usize = 128 * 1024;
/// Most authorization servers of one resource tried.
const MAX_ISSUERS: usize = 3;
const CLIENT_NAME: &str = "Locksmith";
const S256: &str = "S256";

/// How a client proves itself at the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenAuth {
    /// A public client: PKCE only.
    None,
    Basic,
    Post,
}

impl TokenAuth {
    /// Its registered name (RFC 7591).
    fn method(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Basic => "client_secret_basic",
            Self::Post => "client_secret_post",
        }
    }

    fn of_method(method: &str) -> Option<Self> {
        [Self::None, Self::Basic, Self::Post]
            .into_iter()
            .find(|a| a.method() == method)
    }
}

/// Locksmith's client at a server's authorization server, as the control plane keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Client {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub client_id: String,
    pub token_auth: TokenAuth,
    /// The sealed client secret (version 1 of this id).
    #[serde(default)]
    pub secret_credential_id: Option<Uuid>,
    #[serde(default)]
    pub scope: Option<String>,
    pub resource: String,
    #[serde(default)]
    pub iss_required: bool,
    pub redirect_uri: String,
    #[serde(default)]
    pub manual: bool,
    /// The install's own app: its secret is this gateway's setting.
    #[serde(default)]
    pub install_app: bool,
}

/// How the gateway got a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Registered,
    MetadataDocument,
    Manual,
    /// The install's own app at the vendor ([`crate::mcp_apps`]).
    InstallApp,
}

/// A client id to sign users in with. No `Debug`: it may hold the client's secret.
pub struct Registered {
    pub source: Source,
    pub client_id: String,
    pub token_auth: TokenAuth,
    pub secret: Option<SecretString>,
    /// Unix seconds.
    pub secret_expires_at: Option<i64>,
}

/// What discovery found out about a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub registration_endpoint: Option<String>,
    /// The token endpoint's client authentication methods this gateway speaks, best first.
    pub token_auths: Vec<TokenAuth>,
    /// The authorization server takes a client metadata document's address as a client id.
    pub client_documents: bool,
    /// It names itself in its answers (RFC 9207).
    pub iss_required: bool,
    pub scope: Option<String>,
    pub resource: String,
}

/// The gateway's reach: its HTTP client, and whether a test's loopback server stands in for the vendors.
pub struct Reach<'a> {
    /// Connects to public addresses only and follows no redirect.
    pub http: &'a reqwest::Client,
    /// Tests only: plain `http` and loopback addresses.
    pub local: bool,
}

#[derive(Deserialize)]
struct ResourceMetadata {
    resource: String,
    #[serde(default)]
    authorization_servers: Vec<String>,
    #[serde(default)]
    scopes_supported: Vec<String>,
}

#[derive(Deserialize)]
struct ServerMetadata {
    issuer: String,
    #[serde(default)]
    authorization_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint: Option<String>,
    #[serde(default)]
    registration_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    code_challenge_methods_supported: Vec<String>,
    #[serde(default)]
    client_id_metadata_document_supported: bool,
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
    #[serde(default)]
    scopes_supported: Vec<String>,
}

/// A client's metadata: what is registered, and the document served at [`CLIENT_PATH`].
#[derive(Serialize)]
struct ClientMetadata<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id: Option<&'a str>,
    client_name: &'a str,
    application_type: &'a str,
    redirect_uris: [&'a str; 1],
    grant_types: [&'a str; 2],
    response_types: [&'a str; 1],
    token_endpoint_auth_method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'a str>,
}

impl<'a> ClientMetadata<'a> {
    fn new(redirect_uri: &'a str, auth: TokenAuth) -> Self {
        Self {
            client_id: None,
            client_name: CLIENT_NAME,
            application_type: "web",
            redirect_uris: [redirect_uri],
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code"],
            token_endpoint_auth_method: auth.method(),
            scope: None,
        }
    }
}

/// The client metadata document: `client_id` is its own address.
pub fn client_document(client_id: &str, redirect_uri: &str) -> Option<Vec<u8>> {
    serde_json::to_vec(&ClientMetadata {
        client_id: Some(client_id),
        ..ClientMetadata::new(redirect_uri, TokenAuth::None)
    })
    .ok()
}

impl Reach<'_> {
    /// `s` as an address this gateway may call or send a browser to.
    pub fn allowed(&self, s: &str) -> Option<Url> {
        let url = Url::parse(s)
            .ok()
            .filter(|u| s.len() <= 2048 && u.fragment().is_none())?;
        let scheme = url.scheme() == "https" || (self.local && url.scheme() == "http");
        let host = match url.host()? {
            Host::Ipv4(ip) => address_allowed(IpAddr::V4(ip), self.local),
            Host::Ipv6(ip) => address_allowed(IpAddr::V6(ip), self.local),
            Host::Domain(_) => true,
        };
        (scheme && host && url.username().is_empty() && url.password().is_none()).then_some(url)
    }

    /// The JSON at `url`; `None` for anything but a small `200` that reads as `T`.
    async fn json<T: serde::de::DeserializeOwned>(&self, url: &Url) -> Option<T> {
        let resp = self
            .http
            .get(url.clone())
            .header(ACCEPT, "application/json")
            .send()
            .await
            .ok()?;
        if resp.status().as_u16() != 200 {
            return None;
        }
        serde_json::from_slice(&small(resp).await?).ok()
    }

    /// What the server answers a client with no credential: the metadata address and scopes its challenge names.
    async fn challenge(&self, server: &Url) -> Result<Challenge, &'static str> {
        const INITIALIZE: &str = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","#,
            r#""capabilities":{},"clientInfo":{"name":"locksmith-gateway","version":""#,
            env!("CARGO_PKG_VERSION"),
            r#""}}}"#
        );
        let resp = self
            .http
            .post(server.clone())
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json, text/event-stream")
            .body(INITIALIZE)
            .send()
            .await
            .map_err(|_| "unreachable")?;
        Ok(if resp.status().as_u16() == 401 {
            Challenge::read(resp.headers())
        } else {
            Challenge::default()
        })
    }

    /// Finds out where users sign in to `server`.
    pub async fn discover(&self, server: &str) -> Result<Found, &'static str> {
        let server = self.allowed(server).ok_or("no_oauth")?;
        let challenge = self.challenge(&server).await?;
        let named = challenge
            .resource_metadata
            .as_deref()
            .and_then(|u| self.allowed(u));
        let mut resource = None;
        for url in named.into_iter().chain(resource_metadata_urls(&server)) {
            if let Some(m) = self.json::<ResourceMetadata>(&url).await
                && covers(&m.resource, &server)
                && !m.authorization_servers.is_empty()
            {
                resource = Some(m);
                break;
            }
        }
        let (issuers, identifier, scopes) = match resource {
            Some(m) => (m.authorization_servers, m.resource, m.scopes_supported),
            // Before resource metadata, a server's own origin was its authorization server.
            None => (
                vec![server.origin().ascii_serialization()],
                server.as_str().trim_end_matches('/').to_owned(),
                Vec::new(),
            ),
        };
        let mut why = "no_oauth";
        for issuer in issuers.iter().take(MAX_ISSUERS) {
            match self.authorization_server(issuer).await {
                Ok(m) => return self.found(m, identifier, challenge.scope, scopes),
                Err(e) => why = e,
            }
        }
        Err(why)
    }

    async fn authorization_server(&self, issuer: &str) -> Result<ServerMetadata, &'static str> {
        let url = self.allowed(issuer).ok_or("no_oauth")?;
        for at in server_metadata_urls(&url) {
            let Some(m) = self.json::<ServerMetadata>(&at).await else {
                continue;
            };
            // The one looked for, a final slash apart: else another server's metadata could stand in for it.
            if m.issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
                continue;
            }
            if !m.code_challenge_methods_supported.iter().any(|c| c == S256) {
                return Err("no_pkce");
            }
            return Ok(m);
        }
        Err("no_oauth")
    }

    fn found(
        &self,
        m: ServerMetadata,
        resource: String,
        challenged: Option<String>,
        supported: Vec<String>,
    ) -> Result<Found, &'static str> {
        let endpoint = |e: Option<String>| e.filter(|e| self.allowed(e).is_some());
        let authorization_endpoint = endpoint(m.authorization_endpoint).ok_or("no_oauth")?;
        let token_endpoint = endpoint(m.token_endpoint).ok_or("no_oauth")?;
        // Left out, it means `client_secret_basic` (RFC 8414).
        let methods = m
            .token_endpoint_auth_methods_supported
            .unwrap_or_else(|| vec![TokenAuth::Basic.method().to_owned()]);
        let token_auths: Vec<TokenAuth> = [TokenAuth::None, TokenAuth::Basic, TokenAuth::Post]
            .into_iter()
            .filter(|a| methods.iter().any(|m| m == a.method()))
            .collect();
        let mut scope = challenged.or_else(|| (!supported.is_empty()).then(|| supported.join(" ")));
        // The scope that gives a refresh token, where the server has one: without it a sign-in ends in an hour.
        if let Some(s) = &mut scope
            && m.scopes_supported.iter().any(|x| x == "offline_access")
            && !s.split(' ').any(|x| x == "offline_access")
        {
            s.push_str(" offline_access");
        }
        Ok(Found {
            issuer: m.issuer,
            authorization_endpoint,
            token_endpoint,
            registration_endpoint: endpoint(m.registration_endpoint),
            token_auths,
            client_documents: m.client_id_metadata_document_supported,
            iss_required: m.authorization_response_iss_parameter_supported,
            scope: scope.filter(|s| s.len() <= 8192),
            resource,
        })
    }

    /// Makes Locksmith known at the authorization server; `needs_client` when it registers nobody by itself.
    pub async fn register(
        &self,
        found: &Found,
        redirect_uri: &str,
        document: &str,
    ) -> Result<Registered, &'static str> {
        let by_document = || {
            (found.client_documents && found.token_auths.contains(&TokenAuth::None)).then(|| {
                Registered {
                    source: Source::MetadataDocument,
                    client_id: document.to_owned(),
                    token_auth: TokenAuth::None,
                    secret: None,
                    secret_expires_at: None,
                }
            })
        };
        let Some(endpoint) = &found.registration_endpoint else {
            return by_document().ok_or("needs_client");
        };
        let auth = *found.token_auths.first().ok_or("needs_client")?;
        match self.register_at(endpoint, found, redirect_uri, auth).await {
            Err("registration_refused") => by_document().ok_or("registration_refused"),
            r => r,
        }
    }

    async fn register_at(
        &self,
        endpoint: &str,
        found: &Found,
        redirect_uri: &str,
        auth: TokenAuth,
    ) -> Result<Registered, &'static str> {
        #[derive(Deserialize)]
        struct Answer {
            client_id: String,
            #[serde(default)]
            client_secret: Option<String>,
            #[serde(default)]
            client_secret_expires_at: Option<i64>,
            #[serde(default)]
            token_endpoint_auth_method: Option<String>,
        }
        let body = serde_json::to_vec(&ClientMetadata {
            scope: found.scope.as_deref(),
            ..ClientMetadata::new(redirect_uri, auth)
        })
        .map_err(|_| "registration_refused")?;
        let resp = self
            .http
            .post(endpoint)
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|_| "unreachable")?;
        match resp.status().as_u16() {
            200 | 201 => {}
            429 | 500.. => return Err("unreachable"),
            _ => return Err("registration_refused"),
        }
        let raw = Zeroizing::new(small(resp).await.ok_or("registration_refused")?);
        let a: Answer = serde_json::from_slice(&raw).map_err(|_| "registration_refused")?;
        if a.client_id.is_empty() || a.client_id.len() > 2048 {
            return Err("registration_refused");
        }
        let secret = a
            .client_secret
            .filter(|s| !s.is_empty())
            .map(SecretString::from);
        // The server may register another method than the one asked for.
        let token_auth = match a.token_endpoint_auth_method.as_deref() {
            Some(m) => TokenAuth::of_method(m).ok_or("registration_refused")?,
            None => auth,
        };
        if token_auth != TokenAuth::None && secret.is_none() {
            return Err("registration_refused");
        }
        Ok(Registered {
            source: Source::Registered,
            client_id: a.client_id,
            token_auth,
            secret: secret.filter(|_| token_auth != TokenAuth::None),
            // `0`: never.
            secret_expires_at: a.client_secret_expires_at.filter(|s| *s > 0),
        })
    }
}

/// The client an admin registered by hand.
pub fn manual(found: &Found, client_id: String, has_secret: bool) -> Registered {
    let token_auth = match (has_secret, found.token_auths.as_slice()) {
        (false, _) => TokenAuth::None,
        // A vendor whose metadata does not say how, though its docs do.
        (true, _) if let Some(auth) = crate::mcp_apps::token_auth(&found.issuer) => auth,
        (true, auths) if auths.contains(&TokenAuth::Post) && !auths.contains(&TokenAuth::Basic) => {
            TokenAuth::Post
        }
        (true, _) => TokenAuth::Basic,
    };
    Registered {
        source: Source::Manual,
        client_id,
        token_auth,
        secret: None,
        secret_expires_at: None,
    }
}

async fn small(mut resp: reqwest::Response) -> Option<Vec<u8>> {
    let mut raw = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        if raw.len() + chunk.len() > MAX_ANSWER {
            return None;
        }
        raw.extend_from_slice(&chunk);
    }
    Some(raw)
}

/// What a `401`'s `WWW-Authenticate` says.
#[derive(Debug, Default, PartialEq, Eq)]
struct Challenge {
    resource_metadata: Option<String>,
    scope: Option<String>,
}

impl Challenge {
    fn read(headers: &HeaderMap) -> Self {
        let mut c = Self::default();
        for v in headers.get_all(WWW_AUTHENTICATE) {
            let Ok(v) = v.to_str() else { continue };
            for (name, value) in params(v) {
                if name.eq_ignore_ascii_case("resource_metadata") {
                    c.resource_metadata.get_or_insert(value);
                } else if name.eq_ignore_ascii_case("scope") && !value.trim().is_empty() {
                    c.scope.get_or_insert(value);
                }
            }
        }
        c
    }
}

/// The `name="value"` (or `name=value`) parameters of a challenge, quoted text never read as a parameter.
fn params(challenge: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = challenge;
    while let Some(eq) = rest.find('=') {
        let name = rest[..eq]
            .rsplit([' ', ',', '\t'])
            .next()
            .unwrap_or_default()
            .to_owned();
        let after = &rest[eq + 1..];
        let (value, next) = match after.strip_prefix('"') {
            Some(quoted) => {
                let mut value = String::new();
                let mut end = quoted.len();
                let mut chars = quoted.char_indices();
                while let Some((i, c)) = chars.next() {
                    match c {
                        '"' => {
                            end = i + 1;
                            break;
                        }
                        '\\' => value.extend(chars.next().map(|(_, c)| c)),
                        c => value.push(c),
                    }
                }
                (value, &quoted[end..])
            }
            None => {
                let end = after.find([',', ' ']).unwrap_or(after.len());
                (after[..end].to_owned(), &after[end..])
            }
        };
        if !name.is_empty() {
            out.push((name, value));
        }
        rest = next;
    }
    out
}

/// Whether the resource a server's metadata names is the server, or holds it: same origin, and its path or a parent.
fn covers(resource: &str, server: &Url) -> bool {
    let Ok(r) = Url::parse(resource) else {
        return false;
    };
    let base = r.path().trim_end_matches('/');
    let path = server.path().trim_end_matches('/');
    r.origin() == server.origin()
        && r.query().is_none()
        && (path == base || path.strip_prefix(base).is_some_and(|p| p.starts_with('/')))
}

fn at(url: &Url, path: &str) -> Url {
    let mut u = url.clone();
    u.set_query(None);
    u.set_path(path);
    u
}

/// Where a server's resource metadata is, its own path first.
fn resource_metadata_urls(server: &Url) -> Vec<Url> {
    const WELL_KNOWN: &str = "/.well-known/oauth-protected-resource";
    let path = server.path().trim_end_matches('/');
    let mut urls = vec![at(server, &format!("{WELL_KNOWN}{path}"))];
    if !path.is_empty() {
        urls.push(at(server, WELL_KNOWN));
    }
    urls
}

/// Where an authorization server's metadata is, in the order the spec gives.
fn server_metadata_urls(issuer: &Url) -> Vec<Url> {
    const OAUTH: &str = "/.well-known/oauth-authorization-server";
    const OPENID: &str = "/.well-known/openid-configuration";
    let path = issuer.path().trim_end_matches('/');
    if path.is_empty() {
        return vec![at(issuer, OAUTH), at(issuer, OPENID)];
    }
    vec![
        at(issuer, &format!("{OAUTH}{path}")),
        at(issuer, &format!("{OPENID}{path}")),
        at(issuer, &format!("{path}{OPENID}")),
    ]
}

/// Where to send the browser.
pub fn authorize_url(
    client: &Client,
    state: &str,
    challenge: &str,
    redirect_uri: &str,
) -> Option<String> {
    let mut url = Url::parse(&client.authorization_endpoint).ok()?;
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("response_type", "code")
            .append_pair("client_id", &client.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("state", state)
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", S256)
            .append_pair("resource", &client.resource);
        if let Some(scope) = &client.scope {
            q.append_pair("scope", scope);
            // OpenID Connect servers give a refresh token only after asking.
            if scope.split(' ').any(|s| s == "offline_access") {
                q.append_pair("prompt", "consent");
            }
        }
    }
    Some(url.to_string())
}

/// Whether the answer names the authorization server it should come from (RFC 9207).
pub fn issuer_holds(client: &Client, iss: Option<&str>) -> bool {
    match iss {
        Some(iss) => iss == client.issuer,
        None => !client.iss_required,
    }
}

/// Adds the client's part of a token request to `form`; what it returns goes in the `Authorization` header instead.
/// An error when the client needs a secret and none was given.
pub fn client_auth<'a>(
    client: &'a Client,
    secret: Option<&'a SecretString>,
    form: &mut Vec<(&'a str, &'a str)>,
) -> Result<Option<App>, &'static str> {
    // RFC 6749, 2.3.1: both parts are form-encoded before they go in the header.
    let encoded = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    form.push(("resource", &client.resource));
    match (client.token_auth, secret) {
        (TokenAuth::None, _) => form.push(("client_id", &client.client_id)),
        (TokenAuth::Post, Some(s)) => {
            form.push(("client_id", &client.client_id));
            form.push(("client_secret", s.expose_secret()));
        }
        (TokenAuth::Basic, Some(s)) => {
            return Ok(Some(App {
                client_id: encoded(&client.client_id),
                client_secret: SecretString::from(encoded(s.expose_secret())),
            }));
        }
        (_, None) => return Err("not_configured"),
    }
    Ok(None)
}

#[cfg(test)]
#[path = "mcp_oauth_tests.rs"]
mod tests;
