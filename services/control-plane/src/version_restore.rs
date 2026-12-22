//! "Restore this version" on one secret (point-in-time recovery P1, RC-2 and RC-5): the gateway re-seals.
//!
//! Versions are append-only and each version's ciphertext is bound to its own number, so restoring version k of a
//! secret whose newest is N writes a new version N+1 that holds k's value. This API cannot open a value (its KMS may
//! only encrypt, and a browser-sealed data key is sealed to a key only the gateway can unwrap), so it asks the
//! gateway (`POST /internal/v1/version-restores/{restore_id}/reseal`, the gateway service token, the org header).
//! The request names only the restore: the gateway reads the secret and both version numbers back from this API
//! (`GET /internal/v1/version-restores/{restore_id}`), opens version k, seals the value for N+1 under a fresh data
//! key, seals that key to the environment's active X-Wing key, and stores the result
//! (`PUT /internal/v1/version-restores/{restore_id}`). It answers `204` once the version is stored.
//!
//! [`VersionReseal`] is that dependency; [`GatewayVersionReseal`] is the HTTP client. Nothing here logs or returns a
//! token or a response body: a failure is a static label.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use reqwest::{StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;

use crate::share_rewrap::ORG_HEADER;

/// Why the gateway did not store the restored version. A static label per case, never response text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResealError {
    /// The client could not be built or the URL could not be formed.
    Setup,
    /// The gateway did not answer, or answered with a status other than 204 or 409.
    Unavailable,
    /// The gateway answered 409: the secret got a newer version meanwhile, or its seal key changed.
    Conflict,
}

impl ResealError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Setup => "version_reseal_setup",
            Self::Unavailable => "version_reseal_unavailable",
            Self::Conflict => "version_reseal_conflict",
        }
    }
}

pub type ResealFuture<'a> = Pin<Box<dyn Future<Output = Result<(), ResealError>> + Send + 'a>>;

/// Has the gateway write a restored version of a secret (see the module docs).
pub trait VersionReseal: Send + Sync {
    fn reseal(&self, org_id: Uuid, restore_id: Uuid) -> ResealFuture<'_>;
}

/// Asks the gateway over HTTP. No `Debug`/`Clone`: it holds the service token.
pub struct GatewayVersionReseal {
    client: reqwest::Client,
    base: Url,
    token: SecretString,
}

impl GatewayVersionReseal {
    /// `url` is the gateway's base URL (`LOCKSMITH_GATEWAY_URL`); `token` the gateway service token.
    pub fn new(url: &str, token: &SecretString) -> Result<Self, ResealError> {
        let client = ls_http::builder()
            .map_err(|_| ResealError::Setup)?
            .connect_timeout(Duration::from_secs(3))
            // A KMS unwrap, a seal and a write back to this API.
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|_| ResealError::Setup)?;
        let base = Url::parse(url).map_err(|_| ResealError::Setup)?;
        Ok(Self {
            client,
            base,
            token: SecretString::from(token.expose_secret().to_owned()),
        })
    }

    fn url(&self, restore_id: Uuid) -> Result<Url, ResealError> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| ResealError::Setup)?
            .pop_if_empty()
            .extend([
                "internal",
                "v1",
                "version-restores",
                &restore_id.to_string(),
                "reseal",
            ]);
        Ok(url)
    }
}

impl VersionReseal for GatewayVersionReseal {
    fn reseal(&self, org_id: Uuid, restore_id: Uuid) -> ResealFuture<'_> {
        Box::pin(async move {
            let resp = self
                .client
                .post(self.url(restore_id)?)
                .bearer_auth(self.token.expose_secret())
                .header(ORG_HEADER, org_id.to_string())
                .send()
                .await
                .map_err(|e| {
                    ls_service::telemetry::call_unanswered(
                        "gateway",
                        "version_restore",
                        ls_http::error_type(&e),
                    );
                    ResealError::Unavailable
                })?;
            match resp.status() {
                StatusCode::NO_CONTENT => Ok(()),
                StatusCode::CONFLICT => Err(ResealError::Conflict),
                other => {
                    ls_service::telemetry::call_refused(
                        "gateway",
                        "version_restore",
                        other.as_u16(),
                    );
                    Err(ResealError::Unavailable)
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESTORE: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_000000000001);

    #[test]
    fn builds_the_reseal_url() {
        for base in ["http://127.0.0.1:8080", "http://127.0.0.1:8080/"] {
            let g = GatewayVersionReseal::new(base, &SecretString::from("t".to_owned())).unwrap();
            assert_eq!(
                g.url(RESTORE).unwrap().as_str(),
                format!("http://127.0.0.1:8080/internal/v1/version-restores/{RESTORE}/reseal")
            );
        }
    }
}
