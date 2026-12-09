//! Verification of external workload identity tokens (D4 design decisions 3, 5, 6, 7).
//!
//! A GitHub Actions or Kubernetes OIDC JWT is accepted for a policy only when:
//!
//! - its header names an allowed asymmetric algorithm (RS256 or ES256: no `none`, no HS*) and a
//!   `kid`, and the key published under that `kid` by the *policy's* issuer has that same
//!   algorithm (one rate-limited JWKS refresh for an unknown `kid`). `jku`, `x5u` and `x5c`
//!   headers are ignored;
//! - the signature verifies, `iss` equals the stored issuer, `aud` contains the policy audience,
//!   `exp` and `nbf` hold with [`LEEWAY_SECS`] of skew, and `exp - iat` is at most the configured
//!   maximum lifetime.
//!
//! The token lives in [`ExternalToken`] (no `Debug`, `Display`, `Clone` or `Serialize`). Every
//! failure is the same opaque [`Refused`] with a static reason label for the span; no token text
//! reaches an error, log or span.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};
use tracing::Instrument as _;

use crate::Refused;
use crate::issuers::IssuerRegistry;
use crate::jwt;

pub use crate::jwt::{LEEWAY_SECS, MAX_TOKEN_BYTES};
/// Default maximum `exp - iat` (D4 decision 6): GitHub issues about 10 minutes, projected
/// Kubernetes tokens at least 10 minutes.
pub const DEFAULT_MAX_LIFETIME: Duration = Duration::from_secs(3600);
/// The JWT `typ` of a Workload Authorization Grant (draft-carleton-workload-authz-grant).
pub const WAG_TYP: &str = "oauth-wag+jwt";
/// Longest `exp - iat` accepted on a WAG. Grants are meant to be short-lived: one platform
/// issues 45 seconds, the draft's example 300.
pub const WAG_MAX_LIFETIME: Duration = Duration::from_secs(300);

/// Which profile a token is checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Profile {
    /// A CI or cluster OIDC token: `aud` contains the policy audience.
    Oidc,
    /// A Workload Authorization Grant: `typ` is [`WAG_TYP`], `aud` is exactly the
    /// authorization server's issuer (a string or the only array item), `jti` is present and
    /// the lifetime is at most [`WAG_MAX_LIFETIME`].
    Wag,
}

/// A presented external JWT. Deliberately has no `Debug`, `Display`, `Clone` or `Serialize`:
/// it is read once, verified and dropped (zeroized by `SecretString`).
pub struct ExternalToken(SecretString);

impl ExternalToken {
    pub fn new(token: SecretString) -> Self {
        Self(token)
    }

    fn expose(&self) -> &str {
        self.0.expose_secret()
    }
}

impl From<String> for ExternalToken {
    fn from(s: String) -> Self {
        Self(SecretString::from(s))
    }
}

impl<'de> Deserialize<'de> for ExternalToken {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // Mismatched types are reported by serde without echoing the value.
        String::deserialize(d).map(Self::from)
    }
}

/// What a policy pins for verification: the stored issuer URL and audience.
#[derive(Debug, Clone, Copy)]
pub struct TrustAnchor<'a> {
    pub issuer: &'a str,
    pub audience: &'a str,
}

/// The verified claim set of an external token. Contains no token text; it may hold identifying
/// claims (repository, actor), so callers copy out only the claims a policy names.
pub struct ExternalClaims(pub Map<String, Value>);

impl ExternalClaims {
    pub fn as_value(&self) -> Value {
        Value::Object(self.0.clone())
    }
}

#[derive(Deserialize)]
struct Unverified {
    iss: Option<String>,
}

/// Verifies external tokens against per-issuer keys from an [`IssuerRegistry`].
pub struct ExternalVerifier {
    issuers: IssuerRegistry,
    max_lifetime: Duration,
}

impl ExternalVerifier {
    pub fn new(issuers: IssuerRegistry, max_lifetime: Duration) -> Self {
        Self {
            issuers,
            max_lifetime,
        }
    }

    pub fn issuers(&self) -> &IssuerRegistry {
        &self.issuers
    }

    /// Verify `token` for the policy anchored at `anchor`. Runs in a `verify_external_jwt` span
    /// carrying the stored issuer, the outcome and, on refusal, a static reason.
    pub async fn verify_external(
        &self,
        token: &ExternalToken,
        anchor: TrustAnchor<'_>,
    ) -> Result<ExternalClaims, Refused> {
        let span = tracing::info_span!(
            "verify_external_jwt",
            issuer = %anchor.issuer,
            outcome = tracing::field::Empty,
            reason = tracing::field::Empty,
        );
        let result = self
            .verify_inner(token.expose(), anchor, Profile::Oidc)
            .instrument(span.clone())
            .await;
        match &result {
            Ok(_) => span.record("outcome", "ok"),
            Err(Refused(reason)) => span.record("outcome", "rejected").record("reason", *reason),
        };
        result
    }

    /// Verify a Workload Authorization Grant for the registration anchored at `anchor`, whose
    /// `audience` is the authorization server's issuer. Same key rules as
    /// [`Self::verify_external`], plus the WAG profile (draft section 6.1): `typ` is
    /// `oauth-wag+jwt`, `aud` is that one issuer, `jti` is present and the grant lives at most
    /// [`WAG_MAX_LIFETIME`]. Runs in a `verify_wag` span.
    pub async fn verify_wag(
        &self,
        token: &ExternalToken,
        anchor: TrustAnchor<'_>,
    ) -> Result<ExternalClaims, Refused> {
        let span = tracing::info_span!(
            "verify_wag",
            issuer = %anchor.issuer,
            outcome = tracing::field::Empty,
            reason = tracing::field::Empty,
        );
        let result = self
            .verify_inner(token.expose(), anchor, Profile::Wag)
            .instrument(span.clone())
            .await;
        match &result {
            Ok(_) => span.record("outcome", "ok"),
            Err(Refused(reason)) => span.record("outcome", "rejected").record("reason", *reason),
        };
        result
    }

    async fn verify_inner(
        &self,
        token: &str,
        anchor: TrustAnchor<'_>,
        profile: Profile,
    ) -> Result<ExternalClaims, Refused> {
        let (header_alg, kid) = jwt::pre_check(token)?;
        if profile == Profile::Wag && !has_wag_typ(token) {
            return Err(Refused("typ"));
        }
        // A token naming another issuer is refused before any outbound request. The signed `iss`
        // is checked again below; this only spares the issuer a fetch for an obvious mismatch.
        if unverified_issuer(token).as_deref() != Some(anchor.issuer) {
            return Err(Refused("issuer"));
        }
        let key = self
            .issuers
            .key(anchor.issuer, &kid)
            .await
            .map_err(|e| Refused(e.label()))?
            .ok_or(Refused("unknown_key"))?;
        jwt::pin_alg(key.alg, header_alg)?;
        let required: &[&str] = match profile {
            Profile::Oidc => &["exp", "iat", "iss", "aud", "sub"],
            Profile::Wag => &["exp", "iat", "iss", "aud", "sub", "jti"],
        };
        let validation = jwt::validation(key.alg, anchor.issuer, anchor.audience, required);

        let data = jsonwebtoken::decode::<Map<String, Value>>(token, &key.key, &validation)
            .map_err(|_| Refused("invalid"))?;
        let claims = data.claims;
        match profile {
            Profile::Oidc => check_lifetime(&claims, self.max_lifetime)?,
            Profile::Wag => {
                check_lifetime(&claims, WAG_MAX_LIFETIME.min(self.max_lifetime))?;
                check_wag_claims(&claims, anchor.audience)?;
            }
        }
        if claims
            .get("sub")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            return Err(Refused("invalid"));
        }
        Ok(ExternalClaims(claims))
    }
}

/// `iat` present, not in the future beyond the leeway, and `exp - iat` within `max`.
fn check_lifetime(claims: &Map<String, Value>, max: Duration) -> Result<(), Refused> {
    let iat = claims
        .get("iat")
        .and_then(Value::as_u64)
        .ok_or(Refused("invalid"))?;
    let exp = claims
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or(Refused("invalid"))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if iat > now.saturating_add(LEEWAY_SECS) || exp < iat {
        return Err(Refused("invalid"));
    }
    if exp - iat > max.as_secs() {
        return Err(Refused("lifetime"));
    }
    Ok(())
}

/// The header's `typ` is exactly [`WAG_TYP`] (compared case-insensitively, as media types are,
/// RFC 7515 section 4.1.9).
fn has_wag_typ(token: &str) -> bool {
    jsonwebtoken::decode_header(token)
        .ok()
        .and_then(|h| h.typ)
        .is_some_and(|t| t.eq_ignore_ascii_case(WAG_TYP))
}

/// The WAG claim rules the generic validation does not cover: `aud` names only the
/// authorization server (one string, or an array holding just it), and `jti` is a non-empty
/// string.
fn check_wag_claims(claims: &Map<String, Value>, audience: &str) -> Result<(), Refused> {
    let single = match claims.get("aud") {
        Some(Value::String(a)) => a == audience,
        Some(Value::Array(a)) => a.len() == 1 && a[0].as_str() == Some(audience),
        _ => false,
    };
    if !single {
        return Err(Refused("audience"));
    }
    if claims
        .get("jti")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        return Err(Refused("invalid"));
    }
    Ok(())
}

/// The `iss` of an unverified token, to find the registrations that may verify it. Never
/// trusted: the signed `iss` is checked against the registration afterwards.
pub fn peek_issuer(token: &ExternalToken) -> Option<String> {
    unverified_issuer(token.expose())
}

/// The `iss` of an unverified token, for routing checks only.
fn unverified_issuer(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice::<Unverified>(&bytes).ok()?.iss
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn workload_verify_lifetime_cap_and_iat_checks() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let c = |iat: u64, exp: u64| json!({"iat": iat, "exp": exp}).as_object().unwrap().clone();
        let hour = Duration::from_secs(3600);
        assert!(check_lifetime(&c(now, now + 600), hour).is_ok());
        assert!(check_lifetime(&c(now, now + 3600), hour).is_ok());
        assert_eq!(
            check_lifetime(&c(now, now + 3601), hour),
            Err(Refused("lifetime"))
        );
        assert_eq!(
            check_lifetime(&c(now + 600, now + 900), hour),
            Err(Refused("invalid"))
        );
        assert_eq!(
            check_lifetime(&c(now, now - 1), hour),
            Err(Refused("invalid"))
        );
        let no_iat = json!({"exp": now + 60}).as_object().unwrap().clone();
        assert_eq!(check_lifetime(&no_iat, hour), Err(Refused("invalid")));
    }

    #[test]
    fn workload_verify_external_token_deserializes_without_echoing() {
        let t: ExternalToken = serde_json::from_str(r#""abc.def.ghi""#).unwrap();
        assert_eq!(t.expose(), "abc.def.ghi");
        let err = serde_json::from_str::<ExternalToken>(r#"{"t": "canary-value"}"#)
            .err()
            .unwrap();
        assert!(!err.to_string().contains("canary-value"));
    }

    #[test]
    fn workload_verify_wag_audience_must_be_the_one_issuer() {
        let aud = "https://as.example/v1/oauth";
        let c = |v: Value| v.as_object().unwrap().clone();
        assert!(check_wag_claims(&c(json!({"aud": aud, "jti": "j"})), aud).is_ok());
        assert!(check_wag_claims(&c(json!({"aud": [aud], "jti": "j"})), aud).is_ok());
        assert_eq!(
            check_wag_claims(&c(json!({"aud": [aud, "https://other"], "jti": "j"})), aud),
            Err(Refused("audience"))
        );
        assert_eq!(
            check_wag_claims(&c(json!({"aud": "https://other", "jti": "j"})), aud),
            Err(Refused("audience"))
        );
        assert_eq!(
            check_wag_claims(&c(json!({"aud": aud, "jti": ""})), aud),
            Err(Refused("invalid"))
        );
        assert_eq!(
            check_wag_claims(&c(json!({"aud": aud})), aud),
            Err(Refused("invalid"))
        );
    }

    #[test]
    fn workload_verify_wag_typ_is_checked_on_the_header() {
        let enc = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
        let t = |h: Value| format!("{}.{}.sig", enc(&h), enc(&json!({})));
        assert!(has_wag_typ(&t(
            json!({"alg": "ES256", "typ": "oauth-wag+jwt"})
        )));
        assert!(has_wag_typ(&t(
            json!({"alg": "ES256", "typ": "OAUTH-WAG+JWT"})
        )));
        assert!(!has_wag_typ(&t(json!({"alg": "ES256", "typ": "JWT"}))));
        assert!(!has_wag_typ(&t(json!({"alg": "ES256"}))));
    }

    #[test]
    fn workload_verify_unverified_issuer_reads_the_payload_only() {
        let enc = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
        let t = format!(
            "{}.{}.sig",
            enc(&json!({"alg": "ES256"})),
            enc(&json!({"iss": "https://a"}))
        );
        assert_eq!(unverified_issuer(&t).as_deref(), Some("https://a"));
        assert_eq!(unverified_issuer("junk"), None);
    }
}
