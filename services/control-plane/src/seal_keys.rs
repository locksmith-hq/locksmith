//! Where environment seal keys come from (t7 design decisions 2 and 5).
//!
//! The core makes each environment's X-Wing key pair (ML-KEM-768 + X25519, hybrid post-quantum),
//! wraps the private half with the KMS and signs the public half with Ed25519 and ML-DSA-65 (`POST /v1/seal-keys/provision` in `services/core`). This API stores
//! the answer and hands the public half to clients; it never holds a seal private key and
//! cannot sign a key of its own, so a key it made up would fail every client's signature check.
//!
//! [`SealKeySource`] is that dependency. [`CoreSealKeys`] asks the core over HTTP with the
//! service token; `locksmith-server` holds the core in the same process and passes a source
//! that calls it directly ([`crate::server::Embedded`]). Nothing here logs or returns a token or a response body: a failure is a
//! static label.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use reqwest::{StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use uuid::Uuid;

/// The core's settings (`LOCKSMITH_CORE_URL`, `LOCKSMITH_CORE_SERVICE_TOKEN`). No
/// `Debug`/`Clone`: it holds the service token.
pub struct CoreConfig {
    /// The core's base URL, e.g. `http://127.0.0.1:8090`.
    pub url: String,
    pub service_token: SecretString,
}

/// Length of an X-Wing public key, the kind of every seal key the core makes.
pub const SEAL_PUBLIC_KEY_LEN: usize = 1216;
/// Length of the core's hybrid signature: Ed25519 (64) then ML-DSA-65 (3309).
pub const SEAL_SIGNATURE_LEN: usize = 64 + 3309;

/// A seal key the core made. Public data and the KMS-wrapped private half only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionedSealKey {
    pub key_id: Uuid,
    /// X-Wing public key ([`SEAL_PUBLIC_KEY_LEN`] bytes).
    pub public_key: Vec<u8>,
    /// The private half as the KMS wrapped it (an A0-7 `dek-wrap` blob), never the key.
    pub wrapped_private_key: Vec<u8>,
    pub wrap_key_id: String,
    /// Ed25519 then ML-DSA-65 over `(org, environment, key id, public key)`
    /// ([`SEAL_SIGNATURE_LEN`] bytes).
    pub signature: Vec<u8>,
    pub signing_key_id: String,
}

/// Why no key was made. A static label per case, never response text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealKeyError {
    /// The client could not be built or the URL could not be formed.
    Setup,
    /// The core did not answer, or answered with a status other than 200.
    Unavailable,
    /// The core answered 200 with something that is not a seal key.
    Malformed,
}

impl SealKeyError {
    /// The static log reason.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Setup => "seal_key_setup",
            Self::Unavailable => "seal_key_unavailable",
            Self::Malformed => "seal_key_malformed",
        }
    }
}

pub type SealKeyFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ProvisionedSealKey, SealKeyError>> + Send + 'a>>;

/// Makes a fresh seal key for one environment.
pub trait SealKeySource: Send + Sync {
    fn provision(&self, org_id: Uuid, environment_id: Uuid) -> SealKeyFuture<'_>;

    /// The ids of the signers whose seal keys stay in use. A key signed by any other is replaced on its next read,
    /// because no client accepts it any more. `None` when the source does not say: then no key is replaced for it.
    /// [`CoreSealKeys`] does not: a core in its own process is for development, and its signer is not replaced in steps.
    fn trusted_signers(&self) -> Option<Vec<String>> {
        None
    }
}

/// The core's answer, as sent.
#[derive(Deserialize)]
struct Wire {
    key_id: Uuid,
    public_key: String,
    wrapped_private_key: String,
    wrap_key_id: String,
    signature: String,
    signing_key_id: String,
}

impl ProvisionedSealKey {
    /// The checks the table's constraints would otherwise fail on, made before any write.
    /// Every source passes its answer through here, whatever way it reached the core.
    pub fn checked(self) -> Result<Self, SealKeyError> {
        if self.public_key.len() != SEAL_PUBLIC_KEY_LEN
            || self.signature.len() != SEAL_SIGNATURE_LEN
            || !(21..=1044).contains(&self.wrapped_private_key.len())
            || self.wrap_key_id.trim().is_empty()
            || self.signing_key_id.trim().is_empty()
        {
            return Err(SealKeyError::Malformed);
        }
        Ok(self)
    }
}

impl Wire {
    fn checked(self) -> Option<ProvisionedSealKey> {
        ProvisionedSealKey {
            key_id: self.key_id,
            public_key: B64.decode(self.public_key.as_bytes()).ok()?,
            wrapped_private_key: B64.decode(self.wrapped_private_key.as_bytes()).ok()?,
            wrap_key_id: self.wrap_key_id,
            signature: B64.decode(self.signature.as_bytes()).ok()?,
            signing_key_id: self.signing_key_id,
        }
        .checked()
        .ok()
    }
}

/// Parse a `200` body of the core's provision route.
fn parse(body: &[u8]) -> Result<ProvisionedSealKey, SealKeyError> {
    serde_json::from_slice::<Wire>(body)
        .ok()
        .and_then(Wire::checked)
        .ok_or(SealKeyError::Malformed)
}

/// Asks the core over HTTP.
pub struct CoreSealKeys {
    client: reqwest::Client,
    url: Url,
    token: SecretString,
}

impl CoreSealKeys {
    pub fn new(config: &CoreConfig) -> Result<Self, SealKeyError> {
        let client = ls_http::builder()
            .map_err(|_| SealKeyError::Setup)?
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(8))
            .build()
            .map_err(|_| SealKeyError::Setup)?;
        let mut url = Url::parse(&config.url).map_err(|_| SealKeyError::Setup)?;
        url.path_segments_mut()
            .map_err(|_| SealKeyError::Setup)?
            .pop_if_empty()
            .extend(["v1", "seal-keys", "provision"]);
        Ok(Self {
            client,
            url,
            token: SecretString::from(config.service_token.expose_secret().to_owned()),
        })
    }
}

impl SealKeySource for CoreSealKeys {
    fn provision(&self, org_id: Uuid, environment_id: Uuid) -> SealKeyFuture<'_> {
        Box::pin(async move {
            let body = serde_json::json!({ "org_id": org_id, "environment_id": environment_id });
            let mut req = self
                .client
                .post(self.url.clone())
                .bearer_auth(self.token.expose_secret())
                .header(reqwest::header::CONTENT_TYPE, "application/json");
            // The core continues this request's trace.
            for (k, v) in ls_service::telemetry::inject_headers() {
                req = req.header(k, v);
            }
            let resp = req.body(body.to_string()).send().await.map_err(|e| {
                ls_service::telemetry::call_unanswered(
                    "core",
                    "seal_key_provision",
                    ls_http::error_type(&e),
                );
                SealKeyError::Unavailable
            })?;
            if resp.status() != StatusCode::OK {
                ls_service::telemetry::call_refused(
                    "core",
                    "seal_key_provision",
                    resp.status().as_u16(),
                );
                return Err(SealKeyError::Unavailable);
            }
            let bytes = resp.bytes().await.map_err(|e| {
                ls_service::telemetry::call_unanswered(
                    "core",
                    "seal_key_provision",
                    ls_http::error_type(&e),
                );
                SealKeyError::Unavailable
            })?;
            if bytes.len() > 16 * 1024 {
                return Err(SealKeyError::Malformed);
            }
            parse(&bytes)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(public: usize, wrapped: usize, signature: usize) -> Vec<u8> {
        serde_json::json!({
            "key_id": "0198c0de-0000-7000-8000-000000000001",
            "public_key": B64.encode(vec![1u8; public]),
            "wrapped_private_key": B64.encode(vec![2u8; wrapped]),
            "wrap_key_id": "gateway:v1",
            "signature": B64.encode(vec![3u8; signature]),
            "signing_key_id": "seal-sign:0011223344556677",
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn parses_a_core_answer() {
        let key = parse(&wire(SEAL_PUBLIC_KEY_LEN, 80, SEAL_SIGNATURE_LEN)).unwrap();
        assert_eq!(key.public_key, vec![1u8; SEAL_PUBLIC_KEY_LEN]);
        assert_eq!(key.wrapped_private_key.len(), 80);
        assert_eq!(key.signature, vec![3u8; SEAL_SIGNATURE_LEN]);
        assert_eq!(key.wrap_key_id, "gateway:v1");
    }

    #[test]
    fn refuses_wrong_sizes_and_other_bodies() {
        for body in [
            // An X25519-sized key or an Ed25519-only signature (the retired format).
            wire(32, 80, SEAL_SIGNATURE_LEN),
            wire(SEAL_PUBLIC_KEY_LEN, 80, 64),
            wire(SEAL_PUBLIC_KEY_LEN - 1, 80, SEAL_SIGNATURE_LEN),
            wire(SEAL_PUBLIC_KEY_LEN, 80, SEAL_SIGNATURE_LEN + 1),
            wire(SEAL_PUBLIC_KEY_LEN, 20, SEAL_SIGNATURE_LEN),
            wire(SEAL_PUBLIC_KEY_LEN, 1045, SEAL_SIGNATURE_LEN),
            b"{}".to_vec(),
            b"not json".to_vec(),
        ] {
            assert_eq!(parse(&body), Err(SealKeyError::Malformed));
        }
    }

    #[test]
    fn builds_the_provision_url() {
        for base in ["http://127.0.0.1:8090", "http://127.0.0.1:8090/"] {
            let keys = CoreSealKeys::new(&CoreConfig {
                url: base.to_owned(),
                service_token: SecretString::from("t".to_owned()),
            })
            .unwrap();
            assert_eq!(
                keys.url.as_str(),
                "http://127.0.0.1:8090/v1/seal-keys/provision"
            );
        }
    }
}
