//! Sealing an environment's data keys to a Kubernetes cluster's key (plan easier-integrations.md, slice S8).
//!
//! As for a share link ([`crate::share_rewrap`]), this API cannot open a saved value's data key, so it asks the
//! gateway (`POST /internal/v1/kubernetes-clusters/{cluster_id}/rewrap`, the gateway service token, the org header).
//! The request names only the cluster: the gateway reads which versions, and the cluster's public key, back from this
//! API (`GET /internal/v1/kubernetes-clusters/{cluster_id}`), so a caller that holds the token cannot have a data key
//! sealed to a key of its own choosing. One call seals at most [`MAX_KEYS`].
//!
//! Nothing here logs or returns a token or a response body: a failure is a static label.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use reqwest::{StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use uuid::Uuid;

use crate::share_rewrap::{LINK_WRAP_LEN, ORG_HEADER, RewrapError};

/// Most data keys one call seals.
pub const MAX_KEYS: usize = 50;
/// 50 keys of 1188 bytes in base64, with their ids.
const MAX_ANSWER: usize = 128 * 1024;

/// One version's data key, sealed to the cluster. Not secret.
pub struct SealedKey {
    pub secret_id: Uuid,
    pub version: u32,
    pub wrapped_dek: Vec<u8>,
}

pub type RewrapFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<SealedKey>, RewrapError>> + Send + 'a>>;

/// Seals the data keys a cluster still needs to its public key.
pub trait ClusterRewrap: Send + Sync {
    fn rewrap(&self, org_id: Uuid, cluster_id: Uuid) -> RewrapFuture<'_>;
}

#[derive(Deserialize)]
struct WireKey {
    secret_id: Uuid,
    version: u32,
    wrapped_dek: String,
}

#[derive(Deserialize)]
struct Wire {
    cluster_id: Uuid,
    keys: Vec<WireKey>,
}

/// Parse a `200` answer for `cluster_id`: HPKE-wrapped data keys, at most [`MAX_KEYS`].
pub fn parse(body: &[u8], cluster_id: Uuid) -> Result<Vec<SealedKey>, RewrapError> {
    let w: Wire = serde_json::from_slice(body).map_err(|_| RewrapError::Malformed)?;
    if w.cluster_id != cluster_id || w.keys.len() > MAX_KEYS {
        return Err(RewrapError::Malformed);
    }
    w.keys
        .into_iter()
        .map(|k| {
            let wrapped_dek = B64
                .decode(k.wrapped_dek.as_bytes())
                .ok()
                .filter(|b| b.len() == LINK_WRAP_LEN && b[..4] == [0x4c, 0x53, 1, 4])
                .ok_or(RewrapError::Malformed)?;
            Ok(SealedKey {
                secret_id: k.secret_id,
                version: k.version,
                wrapped_dek,
            })
        })
        .collect()
}

/// Asks the gateway over HTTP. No `Debug`/`Clone`: it holds the service token.
pub struct GatewayClusterRewrap {
    client: reqwest::Client,
    base: Url,
    token: SecretString,
}

impl GatewayClusterRewrap {
    /// `url` is the gateway's base URL (`LOCKSMITH_GATEWAY_URL`); `token` the gateway service token.
    pub fn new(url: &str, token: &SecretString) -> Result<Self, RewrapError> {
        let client = ls_http::builder()
            .map_err(|_| RewrapError::Setup)?
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|_| RewrapError::Setup)?;
        Ok(Self {
            client,
            base: Url::parse(url).map_err(|_| RewrapError::Setup)?,
            token: SecretString::from(token.expose_secret().to_owned()),
        })
    }

    fn url(&self, cluster_id: Uuid) -> Result<Url, RewrapError> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| RewrapError::Setup)?
            .pop_if_empty()
            .extend([
                "internal",
                "v1",
                "kubernetes-clusters",
                &cluster_id.to_string(),
                "rewrap",
            ]);
        Ok(url)
    }
}

impl ClusterRewrap for GatewayClusterRewrap {
    fn rewrap(&self, org_id: Uuid, cluster_id: Uuid) -> RewrapFuture<'_> {
        Box::pin(async move {
            let unanswered = |e: reqwest::Error| {
                ls_service::telemetry::call_unanswered(
                    "gateway",
                    "cluster_rewrap",
                    ls_http::error_type(&e),
                );
                RewrapError::Unavailable
            };
            let mut resp = self
                .client
                .post(self.url(cluster_id)?)
                .bearer_auth(self.token.expose_secret())
                .header(ORG_HEADER, org_id.to_string())
                .send()
                .await
                .map_err(unanswered)?;
            if resp.status() != StatusCode::OK {
                ls_service::telemetry::call_refused(
                    "gateway",
                    "cluster_rewrap",
                    resp.status().as_u16(),
                );
                return Err(RewrapError::Unavailable);
            }
            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(unanswered)? {
                if body.len() + chunk.len() > MAX_ANSWER {
                    return Err(RewrapError::Malformed);
                }
                body.extend_from_slice(&chunk);
            }
            parse(&body, cluster_id)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLUSTER: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_000000000001);

    fn answer(cluster: Uuid, keys: usize, len: usize) -> Vec<u8> {
        let mut b = vec![0x4c, 0x53, 1, 4];
        b.resize(len, 7);
        let key = serde_json::json!({
            "secret_id": Uuid::from_u128(9), "version": 2, "wrapped_dek": B64.encode(b)
        });
        serde_json::json!({ "cluster_id": cluster, "keys": vec![key; keys] })
            .to_string()
            .into_bytes()
    }

    #[test]
    fn parses_a_gateway_answer_and_refuses_any_other() {
        let keys = parse(&answer(CLUSTER, 2, LINK_WRAP_LEN), CLUSTER).unwrap();
        assert_eq!((keys.len(), keys[0].version), (2, 2));
        for bad in [
            answer(Uuid::from_u128(2), 1, LINK_WRAP_LEN),
            answer(CLUSTER, 1, LINK_WRAP_LEN - 1),
            answer(CLUSTER, MAX_KEYS + 1, LINK_WRAP_LEN),
            b"{}".to_vec(),
        ] {
            assert!(parse(&bad, CLUSTER).is_err());
        }
        assert!(answer(CLUSTER, MAX_KEYS, LINK_WRAP_LEN).len() < MAX_ANSWER);
    }
}
