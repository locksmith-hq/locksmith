//! Which stored secret a found key is: what this API asks the gateway for.
//!
//! This API can open neither a stored value nor what a scan sealed, so the gateway makes a mark of both
//! (`services/gateway/src/scan_match.rs`) and this API compares the marks. [`ScanMarks`] is that dependency;
//! [`GatewayScanMarks`] is the HTTP client. Nothing here logs or returns a token or a response body.

use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use reqwest::{StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::share_rewrap::ORG_HEADER;

/// What one batch of stored versions may take. The gateway stops opening them after 3 s and stores the marks it made; a
/// call that is cut off before that has done nothing.
const BATCH_TIME: Duration = Duration::from_millis(3500);
const MAX_ANSWER: usize = 128 * 1024;

/// Why there are no marks. A static label per case, never response text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkError {
    /// The client could not be built or the URL could not be formed.
    Setup,
    /// The gateway did not answer, or answered with a status other than 200.
    Unavailable,
    /// The gateway answered 200 with something else than marks.
    Malformed,
}

impl MarkError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Setup => "scan_marks_setup",
            Self::Unavailable => "scan_marks_unavailable",
            Self::Malformed => "scan_marks_malformed",
        }
    }
}

/// What a job sealed, as it came: base64 of both blobs.
#[derive(Debug, Clone, Serialize)]
pub struct SealedFound {
    /// The source's handle, which the blobs are bound to.
    pub source: String,
    pub ciphertext: String,
    pub wrapped_dek: String,
}

/// The marks of the keys one report found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundMarks {
    pub key_id: Uuid,
    /// By the finding's fingerprint. `None` when the key is not compared.
    pub items: Vec<(Vec<u8>, Option<Vec<u8>>)>,
}

pub type MarkFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, MarkError>> + Send + 'a>>;

/// Has the gateway make marks.
pub trait ScanMarks: Send + Sync {
    /// Of the keys a report found.
    fn found(&self, org_id: Uuid, sealed: SealedFound) -> MarkFuture<'_, FoundMarks>;
    /// Of stored versions that have none yet: the gateway reads them from this API and stores the marks here. True
    /// when there may be more.
    fn secrets(&self, org_id: Uuid) -> MarkFuture<'_, bool>;
}

/// Marks what the workspace has stored, a batch at a time while one more can be done before `until`. The next report
/// goes on.
pub async fn mark_secrets(
    marks: &dyn ScanMarks,
    org_id: Uuid,
    until: Instant,
) -> Result<(), MarkError> {
    while marks.secrets(org_id).await? && Instant::now() + BATCH_TIME <= until {}
    Ok(())
}

#[derive(Deserialize)]
struct FoundWire {
    key_id: Uuid,
    items: Vec<ItemWire>,
}

#[derive(Deserialize)]
struct ItemWire {
    fingerprint: String,
    mark: Option<String>,
}

#[derive(Deserialize)]
struct SecretsWire {
    left: bool,
}

fn parse_found(body: &[u8]) -> Option<FoundMarks> {
    let wire: FoundWire = serde_json::from_slice(body).ok()?;
    let of_32 = |b: &Vec<u8>| b.len() == 32;
    let items = wire
        .items
        .into_iter()
        .map(|i| {
            let fingerprint = hex::decode(i.fingerprint).ok().filter(of_32)?;
            let mark = match i.mark {
                None => None,
                Some(m) => Some(B64.decode(m).ok().filter(of_32)?),
            };
            Some((fingerprint, mark))
        })
        .collect::<Option<_>>()?;
    Some(FoundMarks {
        key_id: wire.key_id,
        items,
    })
}

/// Asks the gateway over HTTP. No `Debug`/`Clone`: it holds the service token.
pub struct GatewayScanMarks {
    client: reqwest::Client,
    base: Url,
    token: SecretString,
}

impl GatewayScanMarks {
    /// `url` is the gateway's base URL (`LOCKSMITH_GATEWAY_URL`); `token` the gateway service token.
    pub fn new(url: &str, token: &SecretString) -> Result<Self, MarkError> {
        let client = ls_http::builder()
            .map_err(|_| MarkError::Setup)?
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| MarkError::Setup)?;
        Ok(Self {
            client,
            base: Url::parse(url).map_err(|_| MarkError::Setup)?,
            token: SecretString::from(token.expose_secret().to_owned()),
        })
    }

    async fn call(
        &self,
        org_id: Uuid,
        name: &'static str,
        route: &str,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, MarkError> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| MarkError::Setup)?
            .pop_if_empty()
            .extend(["internal", "v1", route, "marks"]);
        let unanswered = |e: reqwest::Error| {
            ls_service::telemetry::call_unanswered("gateway", name, ls_http::error_type(&e));
            MarkError::Unavailable
        };
        let mut resp = self
            .client
            .post(url)
            .bearer_auth(self.token.expose_secret())
            .header(ORG_HEADER, org_id.to_string())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(unanswered)?;
        if resp.status() != StatusCode::OK {
            ls_service::telemetry::call_refused("gateway", name, resp.status().as_u16());
            return Err(MarkError::Unavailable);
        }
        let mut out = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(unanswered)? {
            if out.len() + chunk.len() > MAX_ANSWER {
                return Err(MarkError::Malformed);
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }
}

impl ScanMarks for GatewayScanMarks {
    fn found(&self, org_id: Uuid, sealed: SealedFound) -> MarkFuture<'_, FoundMarks> {
        Box::pin(async move {
            let body = serde_json::to_vec(&sealed).map_err(|_| MarkError::Malformed)?;
            let answer = self
                .call(org_id, "scan_found_marks", "scan-found", body)
                .await?;
            parse_found(&answer).ok_or(MarkError::Malformed)
        })
    }

    fn secrets(&self, org_id: Uuid) -> MarkFuture<'_, bool> {
        Box::pin(async move {
            let answer = self
                .call(org_id, "scan_secrets_marks", "scan-secrets", Vec::new())
                .await?;
            serde_json::from_slice::<SecretsWire>(&answer)
                .map(|a| a.left)
                .map_err(|_| MarkError::Malformed)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const ORG: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_000000000001);

    async fn gateway(route: &str, answer: ResponseTemplate) -> (MockServer, GatewayScanMarks) {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/internal/v1/{route}/marks")))
            .and(header("authorization", "Bearer test-only"))
            .and(header("x-locksmith-org", ORG.to_string().as_str()))
            .respond_with(answer)
            .mount(&server)
            .await;
        let marks = GatewayScanMarks::new(&server.uri(), &SecretString::from("test-only")).unwrap();
        (server, marks)
    }

    fn sealed() -> SealedFound {
        SealedFound {
            source: "lscan_a".to_owned(),
            ciphertext: "YQ==".to_owned(),
            wrapped_dek: "Yg==".to_owned(),
        }
    }

    #[tokio::test]
    async fn the_gateway_is_given_the_blobs_and_its_marks_are_read() {
        let answer = serde_json::json!({ "key_id": ORG, "items": [
            { "fingerprint": "07".repeat(32), "mark": B64.encode([9; 32]) },
            { "fingerprint": "08".repeat(32), "mark": null },
        ]});
        let (server, marks) = gateway(
            "scan-found",
            ResponseTemplate::new(200).set_body_json(answer),
        )
        .await;
        let got = marks.found(ORG, sealed()).await.unwrap();
        assert_eq!(got.key_id, ORG);
        assert_eq!(
            got.items,
            [(vec![7; 32], Some(vec![9; 32])), (vec![8; 32], None)]
        );
        let asked = &server.received_requests().await.unwrap()[0];
        let body: serde_json::Value = serde_json::from_slice(&asked.body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({ "source": "lscan_a", "ciphertext": "YQ==", "wrapped_dek": "Yg==" })
        );
    }

    #[tokio::test]
    async fn an_answer_that_is_not_marks_is_refused() {
        for bad in [
            serde_json::json!({}),
            serde_json::json!({ "key_id": ORG, "items": [{ "fingerprint": "07", "mark": null }] }),
            serde_json::json!({ "key_id": ORG, "items": [{ "fingerprint": "07".repeat(32), "mark": "YQ==" }] }),
        ] {
            let (_server, marks) =
                gateway("scan-found", ResponseTemplate::new(200).set_body_json(bad)).await;
            assert_eq!(marks.found(ORG, sealed()).await, Err(MarkError::Malformed));
        }
        let long = "a".repeat(MAX_ANSWER + 1);
        let (_server, marks) = gateway(
            "scan-found",
            ResponseTemplate::new(200).set_body_string(long),
        )
        .await;
        assert_eq!(marks.found(ORG, sealed()).await, Err(MarkError::Malformed));
        let (_server, marks) = gateway("scan-found", ResponseTemplate::new(502)).await;
        let refused = marks.found(ORG, sealed()).await.unwrap_err();
        assert_eq!(refused.reason(), "scan_marks_unavailable");
    }

    #[tokio::test]
    async fn stored_versions_are_marked_until_none_is_left() {
        let server = MockServer::start().await;
        for (left, times) in [(true, 2), (false, 1)] {
            Mock::given(method("POST"))
                .and(path("/internal/v1/scan-secrets/marks"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({ "left": left })),
                )
                .up_to_n_times(times)
                .expect(times)
                .mount(&server)
                .await;
        }
        let marks = GatewayScanMarks::new(&server.uri(), &SecretString::from("test-only")).unwrap();
        let until = Instant::now() + Duration::from_secs(60);
        assert_eq!(mark_secrets(&marks, ORG, until).await, Ok(()));
    }

    #[tokio::test]
    async fn no_batch_is_started_that_could_not_be_finished() {
        let answer = ResponseTemplate::new(200).set_body_json(serde_json::json!({ "left": true }));
        let (server, marks) = gateway("scan-secrets", answer).await;
        let until = Instant::now() + Duration::from_secs(3);
        assert_eq!(mark_secrets(&marks, ORG, until).await, Ok(()));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}
