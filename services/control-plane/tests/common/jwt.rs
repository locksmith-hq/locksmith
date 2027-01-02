//! Signed tokens in the tests: a throwaway key, a stub issuer that publishes it, and what tokens hold.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use ls_control_plane::agent_token::AgentTokenSigner;
use p256::pkcs8::EncodePrivateKey as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zeroize::Zeroizing;

/// A deterministic throwaway P-256 key (test only; `seed` makes keys distinct).
pub struct TestKey {
    pub kid: String,
    pub signing: p256::ecdsa::SigningKey,
}

impl TestKey {
    pub fn new(kid: &str, seed: u8) -> Self {
        Self {
            kid: kid.to_owned(),
            signing: p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap(),
        }
    }

    pub fn jwk(&self) -> Value {
        let point = self.signing.verifying_key().to_sec1_point(false);
        json!({
            "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": self.kid,
            "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
        })
    }

    pub fn encoding_key(&self) -> EncodingKey {
        let der = self.signing.to_pkcs8_der().unwrap();
        EncodingKey::from_ec_der(der.as_bytes())
    }

    /// The header [`Self::mint`] signs: ES256 and this key's id.
    pub fn header(&self) -> Header {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.kid.clone());
        header
    }

    pub fn mint(&self, claims: &Value) -> String {
        self.mint_with(self.header(), claims)
    }

    pub fn mint_with(&self, header: Header, claims: &Value) -> String {
        jsonwebtoken::encode(&header, claims, &self.encoding_key()).unwrap()
    }

    /// A Workload Authorization Grant.
    pub fn wag(&self, claims: &Value) -> String {
        self.sign(Some("oauth-wag+jwt"), claims)
    }

    pub fn sign(&self, typ: Option<&str>, claims: &Value) -> String {
        let header = Header {
            typ: typ.map(str::to_owned),
            ..self.header()
        };
        self.mint_with(header, claims)
    }
}

/// Seconds since 1970.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A stub OpenID issuer: discovery plus one JWKS.
pub async fn stub_issuer(key: &TestKey) -> MockServer {
    let server = MockServer::start().await;
    let url = server.uri();
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": url, "jwks_uri": format!("{url}/jwks"),
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [key.jwk()] })))
        .mount(&server)
        .await;
    server
}

/// An unsigned-or-garbage-signature token with a hand-written header.
pub fn raw_token(header: &Value, claims: &Value, signature: &[u8]) -> String {
    let enc = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
    format!(
        "{}.{}.{}",
        enc(header),
        enc(claims),
        URL_SAFE_NO_PAD.encode(signature)
    )
}

/// The claims of `token`, unchecked.
/// Decode a JWT payload without verifying it (to inspect the claim names).
pub fn payload(token: &str) -> Value {
    let part = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

/// The key that signs agent tokens here.
pub fn signer() -> AgentTokenSigner {
    AgentTokenSigner::from_seed(Zeroizing::new([0x5a; 32])).unwrap()
}

/// A PKCE verifier and its S256 challenge.
pub fn pkce() -> (String, String) {
    let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}
