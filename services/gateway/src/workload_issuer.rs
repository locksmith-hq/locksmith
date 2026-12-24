//! Identity tokens this gateway signs, so a workspace's Google Cloud project can trust Locksmith with no stored key
//! (roadmap `keyless-cloud-access.md`, slice K3). The customer makes a workload identity provider that trusts their
//! workspace's own issuer address, `<public url>/v1/workload/<workspace>`, and lets in one subject: the cloud role's
//! public id. So another workspace's token has another issuer, and another cloud role's has another subject.
//!
//! Two small public files per workspace say how to check a token: the issuer's metadata (OpenID Connect Discovery) and
//! its public keys. They are the same for every well-formed workspace id, so they never tell which workspaces exist.
//!
//! The private key opens every customer's Google access, so only this module holds it: it comes from the settings
//! ([`ENV_KEY`]; an SSM SecureString in the cloud, see `ssm_env.rs`), nothing prints or returns it, and a token lives
//! [`LIFETIME_SECS`] and names one audience. To replace it, first list the new public key in [`ENV_OTHER_KEYS`], then
//! swap the two, then drop the old one.

use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    ParsedPublicKey,
};
use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

/// The signing key: a P-256 private key, PKCS#8 PEM (`openssl genpkey -algorithm EC -pkeyopt
/// ec_paramgen_curve:P-256`). Unset: the gateway signs no identity tokens and serves no issuer.
pub const ENV_KEY: &str = "LOCKSMITH_GATEWAY_ISSUER_KEY";
/// Public keys (PEM, one after another) listed next to the signing key's own while it is being replaced.
pub const ENV_OTHER_KEYS: &str = "LOCKSMITH_GATEWAY_ISSUER_OTHER_KEYS";

const PATH: &str = "/v1/workload";
const LIFETIME_SECS: i64 = 300;
/// The start of every P-256 public key in DER (SubjectPublicKeyInfo); the 65-byte point follows.
const P256_SPKI: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Signs identity tokens and serves the files that check them. No `Debug` or `Clone`: it holds the key.
pub struct Issuer {
    /// The gateway's public address, with no `/` at its end.
    base: String,
    key: EcdsaKeyPair,
    kid: String,
    keys: Value,
}

/// Which of the issuer's settings is wrong.
#[derive(Debug, PartialEq, Eq)]
pub enum BadIssuer {
    Key,
    OtherKeys,
    /// The public URL is missing, or is not an `https` address with nothing after its path.
    PublicUrl,
}

/// The DER in each PEM block of `text` labelled `label`; `None` when anything else is in it.
fn pem_blocks(text: &str, label: &str) -> Option<Vec<Zeroizing<Vec<u8>>>> {
    let (begin, end) = (
        format!("-----BEGIN {label}-----"),
        format!("-----END {label}-----"),
    );
    // A setting on one line writes its line breaks out.
    let text = Zeroizing::new(text.replace("\\n", "\n"));
    let mut out = Vec::new();
    let mut rest = text.trim();
    while !rest.is_empty() {
        let (body, after) = rest.strip_prefix(&begin)?.split_once(&end)?;
        let body: Zeroizing<String> =
            Zeroizing::new(body.chars().filter(|c| !c.is_ascii_whitespace()).collect());
        out.push(Zeroizing::new(STANDARD.decode(body.as_bytes()).ok()?));
        rest = after.trim();
    }
    Some(out)
}

/// A public key (its uncompressed point) as a JSON Web Key, with its RFC 7638 thumbprint as the key id.
fn jwk(point: &[u8]) -> Option<(String, Value)> {
    ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point).ok()?;
    let xy = point.strip_prefix(&[4]).filter(|p| p.len() == 64)?;
    let (x, y) = (
        URL_SAFE_NO_PAD.encode(&xy[..32]),
        URL_SAFE_NO_PAD.encode(&xy[32..]),
    );
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let kid = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
    let key = json!({
        "kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": kid, "use": "sig", "alg": "ES256",
    });
    Some((kid, key))
}

/// Whether `id` reads like a workspace's public id.
fn workspace_id(id: &str) -> bool {
    id.strip_prefix("org_").is_some_and(|rest| {
        (1..=64).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

impl Issuer {
    /// The issuer the settings describe, or none without a key.
    pub fn from_settings(
        key: Option<Zeroizing<String>>,
        other_keys: Option<&str>,
        public_url: Option<&Url>,
    ) -> Result<Option<Self>, BadIssuer> {
        let Some(key) = key else {
            return Ok(None);
        };
        // Google reads the files over https only, and compares the issuer's text.
        let base = public_url
            .filter(|u| u.scheme() == "https" && u.query().is_none() && u.fragment().is_none())
            .ok_or(BadIssuer::PublicUrl)?;
        let der = match pem_blocks(&key, "PRIVATE KEY").as_deref() {
            Some([one]) => one.clone(),
            _ => return Err(BadIssuer::Key),
        };
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der)
            .map_err(|_| BadIssuer::Key)?;
        let (kid, own) = jwk(key.public_key().as_ref()).ok_or(BadIssuer::Key)?;
        let mut keys = vec![own];
        for der in pem_blocks(other_keys.unwrap_or(""), "PUBLIC KEY").ok_or(BadIssuer::OtherKeys)? {
            let (_, other) = der
                .strip_prefix(&P256_SPKI)
                .and_then(jwk)
                .ok_or(BadIssuer::OtherKeys)?;
            if !keys.contains(&other) {
                keys.push(other);
            }
        }
        Ok(Some(Self {
            base: base.as_str().trim_end_matches('/').to_owned(),
            key,
            kid,
            keys: json!({ "keys": keys }),
        }))
    }

    /// The address a workspace's provider trusts.
    fn issuer(&self, workspace: &str) -> String {
        format!("{}{PATH}/{workspace}", self.base)
    }

    /// An identity token of `subject` in `workspace`, for `audience` alone.
    pub fn token(
        &self,
        workspace: &str,
        subject: &str,
        audience: &str,
        now: i64,
    ) -> Result<Zeroizing<String>, &'static str> {
        if !workspace_id(workspace) || subject.is_empty() || audience.is_empty() {
            return Err("invalid");
        }
        let header = json!({ "alg": "ES256", "typ": "JWT", "kid": self.kid });
        let claims = json!({
            "iss": self.issuer(workspace),
            "sub": subject,
            "aud": audience,
            "iat": now,
            "exp": now + LIFETIME_SECS,
        });
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = self
            .key
            .sign(&SystemRandom::new(), signed.as_bytes())
            .map_err(|_| "setup")?;
        Ok(Zeroizing::new(format!(
            "{signed}.{}",
            URL_SAFE_NO_PAD.encode(signature.as_ref())
        )))
    }
}

/// The two public files of every workspace's issuer.
pub fn router(issuer: Arc<Issuer>) -> Router {
    Router::new()
        .route(
            &format!("{PATH}/{{workspace}}/.well-known/openid-configuration"),
            get(metadata),
        )
        .route(&format!("{PATH}/{{workspace}}/jwks.json"), get(keys))
        .with_state(issuer)
}

/// Short enough that a key being replaced is seen everywhere within minutes.
fn public(body: Value) -> Response {
    ([(header::CACHE_CONTROL, "public, max-age=300")], Json(body)).into_response()
}

async fn metadata(State(issuer): State<Arc<Issuer>>, Path(workspace): Path<String>) -> Response {
    if !workspace_id(&workspace) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let iss = issuer.issuer(&workspace);
    public(json!({
        "issuer": iss,
        "jwks_uri": format!("{iss}/jwks.json"),
        "response_types_supported": ["id_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
    }))
}

async fn keys(State(issuer): State<Arc<Issuer>>, Path(workspace): Path<String>) -> Response {
    if !workspace_id(&workspace) {
        return StatusCode::NOT_FOUND.into_response();
    }
    public(issuer.keys.clone())
}

#[cfg(test)]
#[path = "workload_issuer_tests.rs"]
pub(crate) mod tests;
