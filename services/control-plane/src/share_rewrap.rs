//! Sharing a saved secret by link (owner decision 2026-12-06: the gateway re-wraps).
//!
//! This API cannot open a saved value: its KMS may only encrypt, and a browser-sealed version's data key is sealed
//! to an environment key only the gateway can unwrap. So for a share of a saved secret it asks the gateway
//! (`POST /internal/v1/shares/{share_id}/rewrap`, the gateway service token, the org header) to seal the version's
//! data key to the link's public key. The request names only the share: the gateway reads the share's secret,
//! version and link public key back from this API itself (`GET /internal/v1/shares/{share_id}`), so a caller that
//! holds the token cannot have a data key sealed to a key of its own choosing.
//!
//! [`ShareRewrap`] is that dependency; [`GatewayRewrap`] is the HTTP client. Nothing here logs or returns a token
//! or a response body: a failure is a static label.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use reqwest::{StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use uuid::Uuid;

/// The org header the gateway's internal routes read, as on this API's.
pub const ORG_HEADER: &str = "X-Locksmith-Org";

/// X-Wing HPKE-wrapped data key: header 20, enc 1120, sealed key 32, tag 16.
pub const LINK_WRAP_LEN: usize = 1188;
/// An X-Wing public key's length: the link key's public half.
pub const LINK_PUBLIC_KEY_LEN: usize = 1216;

/// Why no data key came back. A static label per case, never response text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RewrapError {
    /// The client could not be built or the URL could not be formed.
    Setup,
    /// The gateway did not answer, or answered with a status other than 200.
    Unavailable,
    /// The gateway answered 200 with something that is not a sealed data key.
    Malformed,
}

impl RewrapError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Setup => "share_rewrap_setup",
            Self::Unavailable => "share_rewrap_unavailable",
            Self::Malformed => "share_rewrap_malformed",
        }
    }
}

pub type RewrapFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>, RewrapError>> + Send + 'a>>;

/// Seals a saved secret version's data key to a share link's public key.
pub trait ShareRewrap: Send + Sync {
    fn rewrap(&self, org_id: Uuid, share_id: Uuid) -> RewrapFuture<'_>;
}

#[derive(Deserialize)]
struct Wire {
    share_id: Uuid,
    wrapped_dek: String,
}

/// Parse a `200` answer for `share_id`: an HPKE-wrapped data key (alg_id 3).
pub fn parse(body: &[u8], share_id: Uuid) -> Result<Vec<u8>, RewrapError> {
    let w: Wire = serde_json::from_slice(body).map_err(|_| RewrapError::Malformed)?;
    if w.share_id != share_id {
        return Err(RewrapError::Malformed);
    }
    let blob = B64
        .decode(w.wrapped_dek.as_bytes())
        .map_err(|_| RewrapError::Malformed)?;
    if blob.len() != LINK_WRAP_LEN || blob[..4] != [0x4c, 0x53, 1, 4] {
        return Err(RewrapError::Malformed);
    }
    Ok(blob)
}

/// Asks the gateway over HTTP. No `Debug`/`Clone`: it holds the service token.
pub struct GatewayRewrap {
    client: reqwest::Client,
    base: Url,
    token: SecretString,
}

impl GatewayRewrap {
    /// `url` is the gateway's base URL (`LOCKSMITH_GATEWAY_URL`); `token` the gateway service token.
    pub fn new(url: &str, token: &SecretString) -> Result<Self, RewrapError> {
        let client = ls_http::builder()
            .map_err(|_| RewrapError::Setup)?
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| RewrapError::Setup)?;
        let base = Url::parse(url).map_err(|_| RewrapError::Setup)?;
        Ok(Self {
            client,
            base,
            token: SecretString::from(token.expose_secret().to_owned()),
        })
    }

    fn url(&self, share_id: Uuid) -> Result<Url, RewrapError> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| RewrapError::Setup)?
            .pop_if_empty()
            .extend(["internal", "v1", "shares", &share_id.to_string(), "rewrap"]);
        Ok(url)
    }
}

impl ShareRewrap for GatewayRewrap {
    fn rewrap(&self, org_id: Uuid, share_id: Uuid) -> RewrapFuture<'_> {
        Box::pin(async move {
            let resp = self
                .client
                .post(self.url(share_id)?)
                .bearer_auth(self.token.expose_secret())
                .header(ORG_HEADER, org_id.to_string())
                .send()
                .await
                .map_err(|e| {
                    ls_service::telemetry::call_unanswered(
                        "gateway",
                        "share_rewrap",
                        ls_http::error_type(&e),
                    );
                    RewrapError::Unavailable
                })?;
            if resp.status() != StatusCode::OK {
                ls_service::telemetry::call_refused(
                    "gateway",
                    "share_rewrap",
                    resp.status().as_u16(),
                );
                return Err(RewrapError::Unavailable);
            }
            let bytes = resp.bytes().await.map_err(|e| {
                ls_service::telemetry::call_unanswered(
                    "gateway",
                    "share_rewrap",
                    ls_http::error_type(&e),
                );
                RewrapError::Unavailable
            })?;
            if bytes.len() > 4 * 1024 {
                return Err(RewrapError::Malformed);
            }
            parse(&bytes, share_id)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHARE: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_000000000001);

    fn blob(len: usize, alg: u8) -> String {
        let mut b = vec![0x4c, 0x53, 1, alg];
        b.resize(len, 7);
        B64.encode(b)
    }

    #[test]
    fn parses_a_gateway_answer() {
        let body =
            serde_json::json!({ "share_id": SHARE, "wrapped_dek": blob(1188, 4) }).to_string();
        assert_eq!(parse(body.as_bytes(), SHARE).unwrap().len(), 1188);
    }

    #[test]
    fn refuses_another_share_wrong_sizes_and_other_bodies() {
        let other = Uuid::from_u128(2);
        for (body, share) in [
            (
                serde_json::json!({ "share_id": other, "wrapped_dek": blob(1188, 4) }).to_string(),
                SHARE,
            ),
            (
                serde_json::json!({ "share_id": SHARE, "wrapped_dek": blob(1187, 4) }).to_string(),
                SHARE,
            ),
            (
                serde_json::json!({ "share_id": SHARE, "wrapped_dek": blob(1188, 1) }).to_string(),
                SHARE,
            ),
            ("{}".to_owned(), SHARE),
            ("not json".to_owned(), SHARE),
        ] {
            assert_eq!(parse(body.as_bytes(), share), Err(RewrapError::Malformed));
        }
    }

    #[test]
    fn builds_the_rewrap_url() {
        for base in ["http://127.0.0.1:8080", "http://127.0.0.1:8080/"] {
            let g = GatewayRewrap::new(base, &SecretString::from("t".to_owned())).unwrap();
            assert_eq!(
                g.url(SHARE).unwrap().as_str(),
                format!("http://127.0.0.1:8080/internal/v1/shares/{SHARE}/rewrap")
            );
        }
    }
}
