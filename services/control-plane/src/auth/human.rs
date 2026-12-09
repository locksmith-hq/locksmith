//! Human access-token verification (T1 design decisions 1 and 8).
//!
//! A bearer token is accepted only when its signature verifies against a key in the issuer's
//! JWKS, with the algorithm fixed by that key's type (RS256 or ES256; never `none`, never
//! HS*), and its `iss`, `aud` and `exp` match. No issuer SDK is involved: the issuer is plain
//! configuration (Cognito, Keycloak or any OIDC provider).
//!
//! Failures are all the same to the caller (`401`, no reason). The reason class is kept only as
//! a static label on the `verify_jwt` span; token text never reaches a log, span or error.

use std::time::Duration;

use serde::Deserialize;
use tracing::Instrument as _;

use super::jwks::{DEFAULT_MAX_AGE, DEFAULT_MIN_REFRESH, JwksCache, JwksError};
use super::jwt;

pub use super::jwt::{LEEWAY_SECS, MAX_TOKEN_BYTES};

/// Issuer settings. Public values only: no secret is involved in verifying a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanAuthConfig {
    /// The `iss` claim every token must carry, compared exactly.
    pub issuer: String,
    /// The `aud` every token must include (the API's client id or resource identifier).
    pub audience: String,
    /// Where the issuer publishes its signing keys.
    pub jwks_url: String,
}

/// The verified identity in a token. `subject` is stable per issuer (OIDC Core 5.7); email is
/// informational and never a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanIdentity {
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
    /// The OAuth client the token was issued to (`client_id`, else `azp`), when the issuer sets
    /// one. Used by the MCP route to bind a call to an `mcp_clients` row.
    pub client_id: Option<String>,
    /// When the person last signed in at the issuer (`auth_time`, unix seconds), when present.
    /// A refresh keeps it, so a revoke can tell an old grant from a fresh sign-in.
    pub auth_time: Option<i64>,
    /// How the person signed in at the issuer: through another provider (Google, GitHub, a SAML
    /// or OIDC provider the issuer brokers) or with the issuer's own email and password. Read from
    /// the claims the issuer sets for a brokered sign-in; see [`login_provider`].
    pub login_provider: LoginProvider,
    /// What tells this sign-in from the user's other sign-ins at the issuer, kept across token
    /// refreshes and silent sign-ins through the issuer's session: Keycloak's `sid`, else
    /// `auth_time` (Cognito), else Cognito's `origin_jti`. `None` when the
    /// issuer sets none of them. Not a secret; an email code proves this sign-in.
    pub session: Option<String>,
}

/// The way a person signed in. Not a credential and not trusted for anything but display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginProvider {
    /// The issuer's own accounts: an email and a password (and whatever second factor it asks).
    Password,
    /// A provider the issuer brokered the sign-in to, by the name the issuer gives it (Keycloak's
    /// alias such as `google`, Cognito's provider name such as `Google`).
    Federated(String),
}

pub use ls_oidc_verify::Refused;

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    email: Option<String>,
    email_verified: Option<bool>,
    client_id: Option<String>,
    azp: Option<String>,
    auth_time: Option<i64>,
    /// Keycloak: the issuer session the token belongs to.
    sid: Option<String>,
    /// Cognito access tokens: the id of the sign-in the token was first issued for.
    origin_jti: Option<String>,
    /// Keycloak: the alias of the identity provider a brokered sign-in went through (a
    /// user-session-note mapper puts it in the access token, see the dev realm).
    identity_provider: Option<String>,
    /// Cognito ID tokens: the linked provider identities, each with its `providerName`.
    identities: Option<serde_json::Value>,
    /// Cognito access tokens: a federated user is in the group `<pool id>_<provider name>`.
    #[serde(rename = "cognito:groups")]
    cognito_groups: Option<Vec<String>>,
}

/// The provider behind a sign-in, from the claims each kind of issuer sets for a brokered
/// sign-in. A token with none of them was issued for the issuer's own email and password. A
/// Google issuer itself (`accounts.google.com`) is Google.
fn login_provider(c: &Claims) -> LoginProvider {
    let named = |n: &str| Some(n.trim()).filter(|n| !n.is_empty()).map(str::to_owned);
    if let Some(p) = c.identity_provider.as_deref().and_then(named) {
        return LoginProvider::Federated(p);
    }
    // Cognito puts `identities` in ID tokens as an array; some setups pass it as a JSON string.
    let identities = match &c.identities {
        Some(serde_json::Value::String(s)) => serde_json::from_str(s).ok(),
        other => other.clone(),
    };
    if let Some(p) = identities
        .as_ref()
        .and_then(|v| v.as_array()?.first()?.get("providerName")?.as_str())
        .and_then(named)
    {
        return LoginProvider::Federated(p);
    }
    // The pool id is the last path segment of a Cognito issuer URL.
    let pool = c.iss.rsplit('/').next().unwrap_or_default();
    if c.iss.contains(".amazonaws.com/") && !pool.is_empty() {
        let prefix = format!("{pool}_");
        if let Some(p) = c
            .cognito_groups
            .iter()
            .flatten()
            .find_map(|g| g.strip_prefix(&prefix))
            .and_then(named)
        {
            return LoginProvider::Federated(p);
        }
    }
    if c.iss == "https://accounts.google.com" || c.iss == "accounts.google.com" {
        return LoginProvider::Federated("google".to_owned());
    }
    LoginProvider::Password
}

/// What tells this sign-in apart from the user's others: `sid`, else `auth_time`, else
/// `origin_jti`. `auth_time` comes before `origin_jti` because a console reload signs in again
/// silently through the issuer's own session, which keeps `auth_time` (when the user really
/// authenticated) but can start a new `origin_jti`.
fn session_marker(c: &Claims) -> Option<String> {
    let marker = |v: &Option<String>| {
        v.as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
    };
    marker(&c.sid)
        .map(|s| format!("sid:{s}"))
        .or_else(|| c.auth_time.map(|t| format!("auth_time:{t}")))
        .or_else(|| marker(&c.origin_jti).map(|s| format!("origin_jti:{s}")))
}

/// Verifier for one issuer.
pub struct HumanAuth {
    issuer: String,
    audience: String,
    jwks: JwksCache,
}

impl HumanAuth {
    pub fn new(config: &HumanAuthConfig) -> Result<Self, JwksError> {
        Self::with_refresh(config, DEFAULT_MIN_REFRESH, DEFAULT_MAX_AGE)
    }

    /// As [`Self::new`] with explicit JWKS refresh timing (tests).
    pub fn with_refresh(
        config: &HumanAuthConfig,
        min_refresh: Duration,
        max_age: Duration,
    ) -> Result<Self, JwksError> {
        Ok(Self {
            issuer: config.issuer.clone(),
            audience: config.audience.clone(),
            jwks: JwksCache::new(config.jwks_url.clone(), min_refresh, max_age)?,
        })
    }

    /// Verify `token`. Runs in a `verify_jwt` span carrying the configured issuer and the outcome.
    pub async fn verify(&self, token: &str) -> Result<HumanIdentity, Refused> {
        let span = tracing::info_span!(
            "verify_jwt",
            issuer = %self.issuer,
            outcome = tracing::field::Empty,
            reason = tracing::field::Empty,
        );
        let result = self.verify_inner(token).instrument(span.clone()).await;
        match &result {
            Ok(_) => span.record("outcome", "ok"),
            Err(Refused(reason)) => span.record("outcome", "rejected").record("reason", *reason),
        };
        result
    }

    async fn verify_inner(&self, token: &str) -> Result<HumanIdentity, Refused> {
        let (header_alg, kid) = jwt::pre_check(token)?;
        let key = self.jwks.key(&kid).await.ok_or(Refused("unknown_key"))?;
        jwt::pin_alg(key.alg, header_alg)?;
        let validation = jwt::validation(
            key.alg,
            &self.issuer,
            &self.audience,
            &["exp", "iss", "aud", "sub"],
        );

        let data = jsonwebtoken::decode::<Claims>(token, &key.key, &validation)
            .map_err(|_| Refused("invalid"))?;
        let c = data.claims;
        if c.sub.is_empty() {
            return Err(Refused("invalid"));
        }
        let login_provider = login_provider(&c);
        let session = session_marker(&c);
        Ok(HumanIdentity {
            issuer: c.iss,
            subject: c.sub,
            email: c.email,
            email_verified: c.email_verified.unwrap_or(false),
            client_id: c
                .client_id
                .or(c.azp)
                .map(|id| id.trim().to_owned())
                .filter(|id| !id.is_empty()),
            auth_time: c.auth_time,
            login_provider,
            session,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Claims, LoginProvider, login_provider};

    #[test]
    fn the_session_marker_prefers_sid_then_auth_time() {
        use super::session_marker;
        let base = serde_json::json!({ "iss": "https://kc.test/realms/a", "sub": "s" });
        let with = |extra: serde_json::Value| {
            let mut v = base.clone();
            v.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            session_marker(&claims(v))
        };
        assert_eq!(
            with(serde_json::json!({ "sid": "k1", "auth_time": 5, "origin_jti": "o" })).as_deref(),
            Some("sid:k1")
        );
        assert_eq!(
            with(serde_json::json!({ "auth_time": 5, "origin_jti": "o" })).as_deref(),
            Some("auth_time:5")
        );
        assert_eq!(
            with(serde_json::json!({ "origin_jti": "o" })).as_deref(),
            Some("origin_jti:o")
        );
        assert_eq!(with(serde_json::json!({ "sid": " " })), None);
    }

    fn claims(json: serde_json::Value) -> Claims {
        let mut base = serde_json::json!({ "iss": "https://idp.example/realms/acme", "sub": "s" });
        base.as_object_mut()
            .unwrap()
            .extend(json.as_object().unwrap().clone());
        serde_json::from_value(base).unwrap()
    }

    #[test]
    fn a_token_without_a_brokered_provider_is_email_and_password() {
        assert_eq!(
            login_provider(&claims(serde_json::json!({}))),
            LoginProvider::Password
        );
        assert_eq!(
            login_provider(&claims(serde_json::json!({ "identity_provider": " " }))),
            LoginProvider::Password
        );
    }

    #[test]
    fn keycloak_names_the_brokered_provider() {
        assert_eq!(
            login_provider(&claims(
                serde_json::json!({ "identity_provider": "github" })
            )),
            LoginProvider::Federated("github".into())
        );
    }

    #[test]
    fn cognito_names_it_in_identities_or_in_the_federation_group() {
        let iss = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_Abc";
        assert_eq!(
            login_provider(&claims(serde_json::json!({
                "iss": iss,
                "identities": [{ "providerName": "Google", "userId": "1" }],
            }))),
            LoginProvider::Federated("Google".into())
        );
        assert_eq!(
            login_provider(&claims(serde_json::json!({
                "iss": iss,
                "identities": "[{\"providerName\":\"Google\"}]",
            }))),
            LoginProvider::Federated("Google".into())
        );
        assert_eq!(
            login_provider(&claims(serde_json::json!({
                "iss": iss,
                "cognito:groups": ["admins", "us-east-1_Abc_Google"],
            }))),
            LoginProvider::Federated("Google".into())
        );
        // A group that only looks like a federation group, on another issuer, is ignored.
        assert_eq!(
            login_provider(&claims(serde_json::json!({
                "cognito:groups": ["acme_Google"],
            }))),
            LoginProvider::Password
        );
    }

    #[test]
    fn google_as_the_issuer_is_google() {
        assert_eq!(
            login_provider(&claims(
                serde_json::json!({ "iss": "https://accounts.google.com" })
            )),
            LoginProvider::Federated("google".into())
        );
    }
}
