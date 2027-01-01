//! The console's cookie sign-in: this API is the console's backend for frontend. It signs the
//! person in at the issuer (authorization code with PKCE, and the client secret when the client has
//! one), keeps the issuer's tokens in a [`SessionStore`] and gives the browser only an `HttpOnly`
//! cookie that names the session.
//!
//! On each `/v1` request with that cookie, [`attach`] puts the session's access token in the
//! request as `Authorization: Bearer`, refreshing it first when it is about to expire, so every
//! route checks a cookie request exactly as it checks the bearer token the console sent before:
//! same verification, same user, same 2FA and sign-in rules. Bearer tokens keep working for the
//! CLI, agents and MCP clients; a request carries one or the other, never both.
//!
//! Nothing here logs or returns a token, a code, the cookie or the PKCE verifier.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use zeroize::{Zeroize, Zeroizing};

use super::{SessionId, SessionStore, Unavailable};
use crate::app::AppState;
use crate::problem::ApiError;

/// The session cookie. `__Host-`: only this origin can set it (no `Domain`, `Path=/`, `Secure`).
pub const COOKIE: &str = "__Host-ls_session";
/// Ties a sign-in to the browser that started it: set by `/v1/auth/login`, required by
/// `/v1/auth/callback`, so a callback link someone else started cannot sign this browser in to
/// their account (login CSRF).
pub const SIGN_IN_COOKIE: &str = "__Host-ls_signin";
/// Every request that changes something and authenticates by cookie sends this header with `1`.
/// A cross-site form cannot set a header, and CORS refuses one from a script on another origin.
pub const CSRF_HEADER: &str = "x-locksmith-csrf";
/// Refresh an access token with less than this left, so it does not expire mid-request.
const REFRESH_BEFORE: time::Duration = time::Duration::minutes(2);
/// How long a token answer without `expires_in` is taken to last.
const DEFAULT_TOKEN_LIFE: i64 = 5 * 60;
/// Longest wait for the issuer's token endpoint.
const ISSUER_TIMEOUT: Duration = Duration::from_secs(10);

/// The OAuth client the API signs people in with. Public values, apart from the secret.
pub struct ClientConfig {
    pub client_id: String,
    /// Absent for a public client (the local Keycloak's `locksmith-web`).
    pub client_secret: Option<SecretString>,
    /// Where the browser goes to sign in (the issuer's authorization endpoint).
    pub authorize_url: String,
    /// Where this API exchanges a code and refreshes a token (back channel).
    pub token_url: String,
    /// Where a refresh token is revoked on sign-out (RFC 7009), when the issuer has one.
    pub revoke_url: Option<String>,
    /// RFC 8707 resource indicator to ask for (Cognito puts the API in the audience only then).
    pub resource: Option<String>,
}

/// Cookie sessions for the console: the store, the issuer client and the callback address.
pub struct ConsoleSessions {
    store: Arc<dyn SessionStore>,
    http: reqwest::Client,
    client: ClientConfig,
    authorize_url: url::Url,
    /// `<console>/v1/auth/callback`
    callback_url: String,
}

/// Why the issuer's token endpoint gave no tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuerError {
    /// The issuer answered no (a used or forged code, an ended refresh token).
    Refused,
    /// The issuer could not be reached or answered something unusable.
    Unavailable,
}

/// The issuer's tokens, as a session keeps them (sealed by the store). No `Debug` or `Clone`.
#[derive(Serialize, Deserialize)]
pub(crate) struct Tokens {
    #[serde(rename = "a")]
    pub(crate) access: String,
    #[serde(rename = "r")]
    refresh: Option<String>,
    /// When the access token expires (unix seconds).
    #[serde(rename = "e")]
    expires: i64,
    /// The recorded sign-in this session came from ([`crate::devices`]). None on a session older than the list of
    /// devices, or one that went on to a setup or invite link before its user existed.
    #[serde(rename = "s", default, skip_serializing_if = "Option::is_none")]
    pub(crate) sign_in: Option<SignInRef>,
}

/// Which sign-in of which user a session belongs to: rows of `users` and `user_sign_ins`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SignInRef {
    #[serde(rename = "u")]
    pub(crate) user_id: uuid::Uuid,
    #[serde(rename = "i")]
    pub(crate) id: uuid::Uuid,
}

/// What a request with a live session goes on with.
pub(crate) struct Access {
    pub(crate) token: Zeroizing<String>,
    /// Set when this request refreshed the token: the moment to note that the device was seen.
    refreshed: Option<SignInRef>,
}

/// A sign-in the issuer sent back.
pub(crate) struct Finished {
    pub(crate) tokens: Tokens,
    pub(crate) return_to: String,
    /// The console said the browser is on a tablet ([`LoginHints::device`]).
    pub(crate) tablet: bool,
    /// The issuer was told to ask for the password again.
    pub(crate) asked_again: bool,
}

impl Drop for Tokens {
    fn drop(&mut self) {
        self.access.zeroize();
        if let Some(r) = self.refresh.as_mut() {
            r.zeroize();
        }
    }
}

impl Tokens {
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(serde_json::to_vec(self).unwrap_or_default())
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        serde_json::from_slice(bytes).ok()
    }
}

/// The token endpoint's answer. No `Debug` or `Clone`.
#[derive(Deserialize)]
struct TokenAnswer {
    access_token: String,
    refresh_token: Option<String>,
    expires_in: Option<i64>,
}

impl Drop for TokenAnswer {
    fn drop(&mut self) {
        self.access_token.zeroize();
        if let Some(r) = self.refresh_token.as_mut() {
            r.zeroize();
        }
    }
}

/// A sign-in in progress, kept under its OAuth `state` until the issuer sends the person back.
#[derive(Serialize, Deserialize)]
struct Pending {
    /// The PKCE code verifier.
    #[serde(rename = "v")]
    verifier: String,
    /// Where the console goes once signed in (a path on its own origin).
    #[serde(rename = "r")]
    return_to: String,
    /// SHA-256 of the sign-in cookie the starting browser got (hex).
    #[serde(rename = "b")]
    browser: String,
    #[serde(rename = "t", default)]
    tablet: bool,
    #[serde(rename = "p", default)]
    asked_again: bool,
    /// The provider it was sent to, when the console named one.
    #[serde(rename = "i", default)]
    provider: Option<String>,
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.verifier.zeroize();
    }
}

/// Extra sign-in parameters the console may pass through to the issuer, each checked.
#[derive(Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LoginHints {
    /// Path on the console to come back to (`/…`); default `/`.
    pub return_to: Option<String>,
    /// Cognito: the provider to sign in with (`Google`).
    pub identity_provider: Option<String>,
    /// Keycloak: the provider to sign in with (`google`, `github`).
    pub kc_idp_hint: Option<String>,
    /// The email to fill in on the issuer's page.
    pub login_hint: Option<String>,
    /// `create` opens the issuer's sign-up page; `login` asks again even with a session there.
    pub prompt: Option<String>,
    /// The console's appearance for the issuer's page (`light`, `dark`, `system`).
    pub ls_theme: Option<String>,
    /// `tablet` when the browser is on one and does not say so itself (an iPad presents itself as a Mac). For the
    /// user's list of devices.
    pub device: Option<String>,
}

impl ConsoleSessions {
    pub fn new(
        store: Arc<dyn SessionStore>,
        client: ClientConfig,
        console_url: &str,
    ) -> Result<Self, &'static str> {
        let authorize_url = url::Url::parse(&client.authorize_url).map_err(|_| "authorize URL")?;
        let http = ls_http::builder()
            .map_err(|_| "HTTP client")?
            .timeout(ISSUER_TIMEOUT)
            .build()
            .map_err(|_| "HTTP client")?;
        Ok(Self {
            store,
            http,
            client,
            authorize_url,
            callback_url: format!("{}/v1/auth/callback", console_url.trim_end_matches('/')),
        })
    }

    /// The console's OAuth client at the issuer.
    pub fn client_id(&self) -> &str {
        &self.client.client_id
    }

    pub fn store(&self) -> &dyn SessionStore {
        self.store.as_ref()
    }

    /// Starts a sign-in: keeps its state and PKCE verifier, and returns the issuer's URL to send
    /// the browser to and the sign-in cookie to give it ([`SIGN_IN_COOKIE`]).
    pub async fn begin(&self, hints: &LoginHints) -> Result<(String, Zeroizing<String>), ApiError> {
        if hints.device.as_deref().is_some_and(|d| d != "tablet") {
            return Err(ApiError::validation("device is not valid"));
        }
        let return_to = match hints.return_to.as_deref() {
            None | Some("") => "/".to_owned(),
            Some(p) => safe_return_to(p)
                .ok_or_else(|| ApiError::validation("return_to must be a path on the console"))?
                .to_owned(),
        };
        let state = random_token().ok_or_else(unavailable)?;
        let browser = Zeroizing::new(random_token().ok_or_else(unavailable)?);
        let pending = Pending {
            verifier: random_token().ok_or_else(unavailable)?,
            return_to,
            browser: digest_hex(&browser),
            tablet: hints.device.is_some(),
            asked_again: hints.prompt.as_deref() == Some("login"),
            provider: hints
                .identity_provider
                .as_ref()
                .or(hints.kc_idp_hint.as_ref())
                .filter(|p| is_name(p))
                .cloned(),
        };
        let challenge = {
            use base64::Engine as _;
            use sha2::Digest as _;
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(sha2::Sha256::digest(pending.verifier.as_bytes()))
        };
        let payload = Zeroizing::new(serde_json::to_vec(&pending).unwrap_or_default());
        let now = OffsetDateTime::now_utc();
        if !self
            .store
            .put_sign_in(&state, &payload, now)
            .await
            .map_err(|Unavailable| unavailable())?
        {
            return Err(unavailable());
        }
        let mut url = self.authorize_url.clone();
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("response_type", "code")
                .append_pair("client_id", &self.client.client_id)
                .append_pair("redirect_uri", &self.callback_url)
                .append_pair("scope", "openid email profile")
                .append_pair("state", &state)
                .append_pair("code_challenge", &challenge)
                .append_pair("code_challenge_method", "S256");
            if let Some(r) = &self.client.resource {
                q.append_pair("resource", r);
            }
            for (name, value, ok) in [
                (
                    "identity_provider",
                    &hints.identity_provider,
                    is_name as fn(&str) -> bool,
                ),
                ("kc_idp_hint", &hints.kc_idp_hint, is_name),
                ("login_hint", &hints.login_hint, is_login_hint),
                ("prompt", &hints.prompt, |p: &str| {
                    matches!(p, "create" | "login")
                }),
                ("ls_theme", &hints.ls_theme, |t: &str| {
                    matches!(t, "light" | "dark" | "system")
                }),
            ] {
                if let Some(v) = value.as_deref() {
                    if !ok(v) {
                        return Err(ApiError::validation(format!("{name} is not valid")));
                    }
                    q.append_pair(name, v);
                }
            }
        }
        Ok((url.into(), browser))
    }

    /// Finishes a sign-in: the state must be one this API issued and not yet used, and `browser`
    /// the sign-in cookie of the browser that started it.
    pub(crate) async fn finish(
        &self,
        state: &str,
        code: &str,
        browser: Option<&str>,
    ) -> Result<Finished, ApiError> {
        let pending = self.take(state, browser).await?;
        let tokens = self
            .token_request(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", &self.callback_url),
                ("code_verifier", &pending.verifier),
            ])
            .await
            .map_err(|e| match e {
                IssuerError::Refused => ApiError::unauthenticated(),
                IssuerError::Unavailable => unavailable(),
            })?;
        Ok(Finished {
            tokens,
            return_to: pending.return_to.clone(),
            tablet: pending.tablet,
            asked_again: pending.asked_again,
        })
    }

    /// Ends a sign-in the issuer sent back without a code. Returns the provider it was sent to, when one was named.
    pub(crate) async fn give_up(
        &self,
        state: &str,
        browser: Option<&str>,
    ) -> Result<Option<String>, ApiError> {
        Ok(self.take(state, browser).await?.provider.clone())
    }

    /// Takes the sign-in `state` names, once, for the browser that started it.
    async fn take(&self, state: &str, browser: Option<&str>) -> Result<Pending, ApiError> {
        let now = OffsetDateTime::now_utc();
        let pending = self
            .store
            .take_sign_in(state, now)
            .await
            .map_err(|Unavailable| unavailable())?
            .and_then(|p| serde_json::from_slice::<Pending>(p.expose()).ok())
            .ok_or_else(|| {
                ApiError::validation("This sign-in expired or was already used. Sign in again.")
            })?;
        let same_browser = browser.is_some_and(|b| {
            use subtle::ConstantTimeEq as _;
            bool::from(digest_hex(b).as_bytes().ct_eq(pending.browser.as_bytes()))
        });
        if !same_browser {
            return Err(ApiError::validation(
                "This sign-in was started in another browser. Sign in again.",
            ));
        }
        Ok(pending)
    }

    /// A new session for `user_id` holding `tokens`.
    pub(crate) async fn create(
        &self,
        user_id: uuid::Uuid,
        tokens: &Tokens,
    ) -> Result<SessionId, ApiError> {
        self.store
            .create(user_id, &tokens.encode(), OffsetDateTime::now_utc())
            .await
            .map_err(|Unavailable| unavailable())
    }

    /// The session's access token, refreshed first when it is about to expire. `None` when the
    /// session is gone, or its refresh token was refused (the session is then ended).
    pub(crate) async fn access_token(
        &self,
        id: &SessionId,
        now: OffsetDateTime,
    ) -> Result<Option<Access>, Unavailable> {
        let kept = |t: &Tokens| Access {
            token: Zeroizing::new(t.access.clone()),
            refreshed: None,
        };
        let Some(session) = self.store.touch(id, now).await? else {
            return Ok(None);
        };
        let Some(tokens) = Tokens::decode(session.payload.expose()) else {
            return Ok(None);
        };
        let fresh_until = OffsetDateTime::from_unix_timestamp(tokens.expires)
            .unwrap_or(OffsetDateTime::UNIX_EPOCH);
        if fresh_until - now > REFRESH_BEFORE {
            return Ok(Some(kept(&tokens)));
        }
        let Some(refresh) = tokens.refresh.as_deref() else {
            return Ok((fresh_until > now).then(|| kept(&tokens)));
        };
        match self
            .token_request(&[("grant_type", "refresh_token"), ("refresh_token", refresh)])
            .await
        {
            Ok(mut new) => {
                // An issuer that does not rotate refresh tokens sends none back: keep ours.
                if new.refresh.is_none() {
                    new.refresh = tokens.refresh.clone();
                }
                new.sign_in = tokens.sign_in;
                if self.store.update(id, &session, &new.encode(), now).await? {
                    return Ok(Some(Access {
                        refreshed: new.sign_in,
                        ..kept(&new)
                    }));
                }
                // Another request refreshed it first: use what it stored.
                let Some(winner) = self.store.touch(id, now).await? else {
                    return Ok(None);
                };
                Ok(Tokens::decode(winner.payload.expose()).map(|t| kept(&t)))
            }
            // Refused while the current token still works: most likely another request just
            // used the same refresh token (an issuer that rotates them). Serve the current token;
            // a refresh token that really ended shows once the access token expires.
            Err(IssuerError::Refused) if fresh_until > now => Ok(Some(kept(&tokens))),
            Err(IssuerError::Refused) => {
                // Refreshed by another request meanwhile: use its token.
                if let Some(now_stored) = self.store.touch(id, now).await?
                    && now_stored.payload.expose() != session.payload.expose()
                {
                    return Ok(Tokens::decode(now_stored.payload.expose()).map(|t| kept(&t)));
                }
                self.store.end(id).await?;
                Ok(None)
            }
            // The issuer is down: the current token serves while it lasts.
            Err(IssuerError::Unavailable) if fresh_until > now => Ok(Some(kept(&tokens))),
            Err(IssuerError::Unavailable) => Err(Unavailable),
        }
    }

    /// The session's recorded sign-in. The outer `None`: the session is over.
    pub(crate) async fn sign_in_of(
        &self,
        id: &SessionId,
    ) -> Result<Option<Option<SignInRef>>, Unavailable> {
        let session = self.store.touch(id, OffsetDateTime::now_utc()).await?;
        Ok(session
            .and_then(|s| Tokens::decode(s.payload.expose()))
            .map(|t| t.sign_in))
    }

    /// Notes which recorded sign-in a session without one came from. `false` when the session changed meanwhile.
    pub(crate) async fn name_sign_in(
        &self,
        id: &SessionId,
        sign_in: SignInRef,
    ) -> Result<bool, Unavailable> {
        let now = OffsetDateTime::now_utc();
        let Some(session) = self.store.touch(id, now).await? else {
            return Ok(false);
        };
        let Some(mut tokens) = Tokens::decode(session.payload.expose()) else {
            return Ok(false);
        };
        tokens.sign_in = Some(sign_in);
        self.store.update(id, &session, &tokens.encode(), now).await
    }

    /// Ends the session and revokes its refresh token at the issuer (best effort).
    pub async fn sign_out(&self, id: &SessionId) -> Result<(), Unavailable> {
        let now = OffsetDateTime::now_utc();
        let tokens = self
            .store
            .touch(id, now)
            .await?
            .and_then(|s| Tokens::decode(s.payload.expose()));
        self.store.end(id).await?;
        if let (Some(url), Some(refresh)) = (
            self.client.revoke_url.as_deref(),
            tokens.as_ref().and_then(|t| t.refresh.as_deref()),
        ) {
            let body = form(
                &[("token", refresh), ("token_type_hint", "refresh_token")],
                &self.client,
            );
            if self.post(url, body).await.is_err() {
                tracing::warn!("console sign-out: the issuer did not revoke the refresh token");
            }
        }
        Ok(())
    }

    async fn token_request(&self, params: &[(&str, &str)]) -> Result<Tokens, IssuerError> {
        let body = form(params, &self.client);
        let (status, bytes) = self.post(&self.client.token_url, body).await?;
        if status.is_client_error() {
            return Err(IssuerError::Refused);
        }
        if !status.is_success() {
            return Err(IssuerError::Unavailable);
        }
        let answer: TokenAnswer =
            serde_json::from_slice(&bytes).map_err(|_| IssuerError::Unavailable)?;
        let life = answer
            .expires_in
            .unwrap_or(DEFAULT_TOKEN_LIFE)
            .clamp(0, 24 * 60 * 60);
        Ok(Tokens {
            access: answer.access_token.clone(),
            refresh: answer.refresh_token.clone(),
            expires: OffsetDateTime::now_utc().unix_timestamp() + life,
            sign_in: None,
        })
    }

    async fn post(
        &self,
        url: &str,
        body: Zeroizing<String>,
    ) -> Result<(StatusCode, Zeroizing<Vec<u8>>), IssuerError> {
        let mut req = self
            .http
            .post(url)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .body(body.to_string());
        if let Some(secret) = &self.client.client_secret {
            req = req.basic_auth(&self.client.client_id, Some(secret.expose_secret()));
        }
        let resp = req.send().await.map_err(|_| IssuerError::Unavailable)?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|_| IssuerError::Unavailable)?;
        Ok((status, Zeroizing::new(bytes.to_vec())))
    }
}

/// A form body; names the client when it has no secret (a public client).
fn form(params: &[(&str, &str)], client: &ClientConfig) -> Zeroizing<String> {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    s.extend_pairs(params);
    if client.client_secret.is_none() {
        s.append_pair("client_id", &client.client_id);
    }
    Zeroizing::new(s.finish())
}

fn unavailable() -> ApiError {
    ApiError::bare(crate::problem::Kind::Unavailable)
}

/// 32 random bytes, base64url.
pub(crate) fn random_token() -> Option<String> {
    use base64::Engine as _;
    let random = ls_crypto::SecretKey32::random().ok()?;
    Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random.expose()))
}

fn is_name(v: &str) -> bool {
    (1..=64).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

fn is_login_hint(v: &str) -> bool {
    (1..=254).contains(&v.len()) && !v.chars().any(char::is_control)
}

/// `path` when it stays on the console's own origin: starts with one `/`, no scheme, no host,
/// no backslash or control character.
pub fn safe_return_to(path: &str) -> Option<&str> {
    let ok = path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains('\\')
        && !path.chars().any(char::is_control)
        && path.len() <= 2048;
    ok.then_some(path)
}

/// The session id in the request's cookies, as sent (not checked).
fn cookie(headers: &HeaderMap) -> Option<&str> {
    cookie_named(headers, COOKIE)
}

/// The value of the cookie `name`, as sent.
pub fn cookie_named<'h>(headers: &'h HeaderMap, name: &str) -> Option<&'h str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix(name)?.strip_prefix('='))
}

/// `Set-Cookie` for the sign-in cookie: lives as long as the sign-in may take.
pub fn set_sign_in_cookie(value: &str) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{SIGN_IN_COOKIE}={value}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age={}",
        super::OAUTH_TTL.as_secs()
    ))
    .unwrap_or_else(|_| clear_sign_in_cookie())
}

/// `Set-Cookie` that removes the sign-in cookie.
pub fn clear_sign_in_cookie() -> HeaderValue {
    HeaderValue::from_static("__Host-ls_signin=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0")
}

/// SHA-256 of `v`, hex.
fn digest_hex(v: &str) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(v.as_bytes())
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// The session id cookie of a request, if it has a valid shape.
pub fn session_id(headers: &HeaderMap) -> Option<SessionId> {
    cookie(headers).and_then(SessionId::from_cookie)
}

/// `Set-Cookie` for a session.
pub fn set_cookie(id: &SessionId) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{COOKIE}={}; HttpOnly; Secure; SameSite=Lax; Path=/",
        id.cookie_value()
    ))
    .unwrap_or_else(|_| clear_cookie())
}

/// `Set-Cookie` that removes the session cookie.
pub fn clear_cookie() -> HeaderValue {
    HeaderValue::from_static(
        "__Host-ls_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
    )
}

/// Routes that read the cookie themselves (or need none): the middleware only checks CSRF.
fn own_cookie(path: &str) -> bool {
    path.starts_with("/v1/auth/login")
        || path.starts_with("/v1/auth/callback")
        || path.starts_with("/v1/auth/logout")
}

/// Whether a request to `path` may be authenticated by the session cookie: every `/v1` route but
/// the agent sign-in for MCP clients under `/v1/oauth`, which is bearer only. The consent the
/// console posts there (`/v1/oauth/authorize`) is the person's, so it takes the cookie. `/mcp` and
/// `/internal` are outside `/v1`.
fn by_cookie(path: &str) -> bool {
    path.starts_with("/v1/") && (!path.starts_with("/v1/oauth") || path == "/v1/oauth/authorize")
}

/// Where the 2FA code is entered: a cookie session moves to a new id after it (no fixation).
const CODE_VERIFY_PATHS: [&str; 2] = ["/v1/me/sign-in-code/verify", "/v1/me/authenticator/confirm"];

/// Middleware: a `/v1` request with the session cookie is authenticated by it (see the module
/// doc). Runs once per request, before anything reads the `Authorization` header.
pub async fn attach(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let Some(sessions) = state.console_sessions() else {
        return next.run(req).await;
    };
    let path = req.uri().path();
    if !by_cookie(path) {
        return next.run(req).await;
    }
    if cookie(req.headers()).is_none() {
        return next.run(req).await;
    }
    if req.headers().contains_key(header::AUTHORIZATION) {
        // Refused, and the cookie goes: a console back on bearer tokens (cookie sessions turned off)
        // would otherwise send a cookie it cannot clear with every request until it expires.
        let mut r = ApiError::unauthenticated().into_response();
        r.headers_mut().append(header::SET_COOKIE, clear_cookie());
        return r;
    }
    let safe = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if !safe
        && req
            .headers()
            .get(CSRF_HEADER)
            .is_none_or(|v| v.as_bytes() != b"1")
    {
        return ApiError::forbidden().into_response();
    }
    if own_cookie(path) {
        return next.run(req).await;
    }
    let rotate = req.method() == Method::POST && CODE_VERIFY_PATHS.contains(&path);
    let signed_out = || {
        let mut r = ApiError::unauthenticated().into_response();
        r.headers_mut().append(header::SET_COOKIE, clear_cookie());
        r
    };
    let Some(id) = session_id(req.headers()) else {
        return signed_out();
    };
    let now = OffsetDateTime::now_utc();
    let access = match sessions.access_token(&id, now).await {
        Ok(Some(a)) => a,
        Ok(None) => return signed_out(),
        // Fail closed, but not as "signed out": the store or the issuer cannot vouch for the
        // session now, and the console retries instead of starting a new sign-in.
        Err(Unavailable) => return unavailable().into_response(),
    };
    if let Some(sign_in) = access.refreshed {
        let caller = crate::caller::Caller::of_request(&state, &req);
        match crate::devices::seen(state.db(), sign_in, &caller).await {
            Ok(true) => {}
            // Signed out from another device while this session was being made: it ends here.
            Ok(false) => {
                return match sessions.store.end(&id).await {
                    Ok(()) => signed_out(),
                    Err(Unavailable) => unavailable().into_response(),
                };
            }
            // The database layer logged why. The session itself is fine: the next refresh tries again.
            Err(_) => {}
        }
    }
    let Ok(value) = HeaderValue::from_str(&format!("Bearer {}", access.token.as_str())) else {
        return signed_out();
    };
    req.headers_mut().insert(header::AUTHORIZATION, value);
    let mut resp = next.run(req).await;
    if rotate && resp.status().is_success() {
        match rotate_session(sessions, &id).await {
            Ok(Some(new)) => {
                resp.headers_mut()
                    .append(header::SET_COOKIE, set_cookie(&new));
            }
            // Changed or ended meanwhile: the next request tells.
            Ok(None) => {}
            Err(Unavailable) => {
                tracing::warn!("console session not moved to a new id after the 2FA code");
            }
        }
    }
    resp
}

async fn rotate_session(
    sessions: &ConsoleSessions,
    id: &SessionId,
) -> Result<Option<SessionId>, Unavailable> {
    let now = OffsetDateTime::now_utc();
    let Some(session) = sessions.store.touch(id, now).await? else {
        return Ok(None);
    };
    let payload = Zeroizing::new(session.payload.expose().to_vec());
    sessions.store.rotate(id, &session, &payload, now).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_return_path_stays_on_the_console() {
        for ok in ["/", "/secrets", "/a?b=c#d", "/connect?x=//y"] {
            assert_eq!(safe_return_to(ok), Some(ok), "{ok}");
        }
        for bad in [
            "",
            "//evil.example",
            "/\\evil.example",
            "https://evil.example",
            "evil",
            "javascript:alert(1)",
            "/a\nb",
        ] {
            assert_eq!(safe_return_to(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_cookie_is_found_among_others() {
        let mut h = HeaderMap::new();
        let id = "a".repeat(43);
        h.append(
            header::COOKIE,
            HeaderValue::from_str(&format!("x=1; {COOKIE}={id}; y=2")).unwrap(),
        );
        assert_eq!(cookie(&h), Some(id.as_str()));
        assert!(session_id(&h).is_some());
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            HeaderValue::from_static("__Host-ls_sessionx=1"),
        );
        assert_eq!(cookie(&h), None);
    }

    #[test]
    fn the_cookie_is_host_only_http_only_and_secure() {
        let c = set_cookie(&SessionId::from_cookie(&"b".repeat(43)).unwrap());
        let c = c.to_str().unwrap();
        assert!(c.starts_with("__Host-ls_session="));
        for part in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/"] {
            assert!(c.contains(part), "{part}");
        }
        assert!(!c.contains("Domain"));
    }

    #[test]
    fn the_cookie_serves_v1_and_the_mcp_consent_but_not_the_agent_sign_in() {
        for yes in ["/v1/me", "/v1/orgs/current", "/v1/oauth/authorize"] {
            assert!(by_cookie(yes), "{yes}");
        }
        for no in [
            "/v1/oauth/token",
            "/v1/oauth/register",
            "/v1/oauth/jwks.json",
            "/v1/oauth/authorize/extra",
            "/mcp",
            "/internal/x",
            "/v1",
        ] {
            assert!(!by_cookie(no), "{no}");
        }
    }
}
