//! Sealing the secrets a service account reads to its job's key (ci-and-terminal-secrets.md, "How a value is read").
//!
//! As for a share link ([`crate::share_rewrap`]), this API cannot open a saved value's data key, so it asks the gateway
//! (`POST /internal/v1/service-account-reads/rewrap`, the gateway service token, the org header). The request carries
//! the service account token and the job's public key. The gateway verifies the token itself, seals only to the key the
//! token was made for, and asks this API whether the account may read each version
//! (`POST /internal/v1/service-account-reads/confirm`), so the service token alone gets nothing sealed.
//!
//! Nothing here logs or returns a token or a response body: a failure is a static label.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use reqwest::{StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::share_rewrap::{LINK_WRAP_LEN, ORG_HEADER, RewrapError};

/// Most secrets one read gives.
pub const MAX_READ: usize = 100;
/// 100 keys of 1188 bytes in base64, with their ids.
const MAX_ANSWER: usize = 256 * 1024;

/// One version of a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadVersion {
    pub secret_id: Uuid,
    pub version: u32,
}

/// What is to be sealed, and to whom. No `Debug`: it holds the service account token.
pub struct ReadAsk {
    pub org_id: Uuid,
    pub token: SecretString,
    /// The job's X-Wing public key, in base64.
    pub public_key: String,
    pub items: Vec<ReadVersion>,
}

pub type RewrapFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<Vec<u8>>, RewrapError>> + Send + 'a>>;

/// Seals the data key of every version asked for, in the order asked. All or nothing.
pub trait ReadRewrap: Send + Sync {
    fn rewrap(&self, ask: ReadAsk) -> RewrapFuture<'_>;

    /// The same for an approved export of a workspace. The request names no key: the gateway reads it back from this
    /// API (`POST /internal/v1/workspace-exports/{export_id}/confirm`).
    fn rewrap_export(
        &self,
        org_id: Uuid,
        export: Uuid,
        items: Vec<ReadVersion>,
    ) -> RewrapFuture<'_>;
}

#[derive(Serialize)]
struct WireExport<'a> {
    items: &'a [ReadVersion],
}

#[derive(Serialize)]
struct WireAsk<'a> {
    token: &'a str,
    public_key: &'a str,
    items: &'a [ReadVersion],
}

#[derive(Deserialize)]
struct WireKey {
    secret_id: Uuid,
    version: u32,
    wrapped_dek: String,
}

#[derive(Deserialize)]
struct Wire {
    keys: Vec<WireKey>,
}

/// Parse a `200` answer: an HPKE-wrapped data key for each of `items`, in any order.
pub fn parse(body: &[u8], items: &[ReadVersion]) -> Result<Vec<Vec<u8>>, RewrapError> {
    let w: Wire = serde_json::from_slice(body).map_err(|_| RewrapError::Malformed)?;
    if w.keys.len() != items.len() {
        return Err(RewrapError::Malformed);
    }
    items
        .iter()
        .map(|i| {
            w.keys
                .iter()
                .find(|k| k.secret_id == i.secret_id && k.version == i.version)
                .and_then(|k| B64.decode(k.wrapped_dek.as_bytes()).ok())
                .filter(|b| b.len() == LINK_WRAP_LEN && b[..4] == [0x4c, 0x53, 1, 4])
                .ok_or(RewrapError::Malformed)
        })
        .collect()
}

/// Asks the gateway over HTTP. No `Debug`/`Clone`: it holds the service token.
pub struct GatewayReadRewrap {
    client: reqwest::Client,
    base: Url,
    token: SecretString,
}

impl GatewayReadRewrap {
    /// `url` is the gateway's base URL (`LOCKSMITH_GATEWAY_URL`); `token` the gateway service token.
    pub fn new(url: &str, token: &SecretString) -> Result<Self, RewrapError> {
        let client = ls_http::builder()
            .map_err(|_| RewrapError::Setup)?
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|_| RewrapError::Setup)?;
        let mut base = Url::parse(url).map_err(|_| RewrapError::Setup)?;
        base.path_segments_mut()
            .map_err(|_| RewrapError::Setup)?
            .pop_if_empty()
            .extend(["internal", "v1"]);
        Ok(Self {
            client,
            base,
            token: SecretString::from(token.expose_secret().to_owned()),
        })
    }

    /// `call` names the request in telemetry.
    async fn ask(
        &self,
        call: &'static str,
        path: &[&str],
        org_id: Uuid,
        body: &impl Serialize,
        items: &[ReadVersion],
    ) -> Result<Vec<Vec<u8>>, RewrapError> {
        let unanswered = |e: reqwest::Error| {
            ls_service::telemetry::call_unanswered("gateway", call, ls_http::error_type(&e));
            RewrapError::Unavailable
        };
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|()| RewrapError::Setup)?
            .extend(path);
        let mut resp = self
            .client
            .post(url)
            .bearer_auth(self.token.expose_secret())
            .header(ORG_HEADER, org_id.to_string())
            .json(body)
            .send()
            .await
            .map_err(unanswered)?;
        if resp.status() != StatusCode::OK {
            ls_service::telemetry::call_refused("gateway", call, resp.status().as_u16());
            return Err(RewrapError::Unavailable);
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(unanswered)? {
            if body.len() + chunk.len() > MAX_ANSWER {
                return Err(RewrapError::Malformed);
            }
            body.extend_from_slice(&chunk);
        }
        parse(&body, items)
    }
}

impl ReadRewrap for GatewayReadRewrap {
    fn rewrap(&self, ask: ReadAsk) -> RewrapFuture<'_> {
        Box::pin(async move {
            let body = WireAsk {
                token: ask.token.expose_secret(),
                public_key: &ask.public_key,
                items: &ask.items,
            };
            let path = ["service-account-reads", "rewrap"];
            self.ask("read_rewrap", &path, ask.org_id, &body, &ask.items)
                .await
        })
    }

    fn rewrap_export(
        &self,
        org_id: Uuid,
        export: Uuid,
        items: Vec<ReadVersion>,
    ) -> RewrapFuture<'_> {
        Box::pin(async move {
            let id = export.to_string();
            let path = ["workspace-exports", id.as_str(), "rewrap"];
            let body = WireExport { items: &items };
            self.ask("export_rewrap", &path, org_id, &body, &items)
                .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_partial_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn item(n: u128) -> ReadVersion {
        ReadVersion {
            secret_id: Uuid::from_u128(n),
            version: 2,
        }
    }

    fn answer(items: &[ReadVersion], len: usize) -> serde_json::Value {
        let keys: Vec<_> = items
            .iter()
            .map(|i| {
                let mut b = vec![0x4c, 0x53, 1, 4];
                b.resize(len, u8::try_from(i.secret_id.as_u128()).unwrap());
                serde_json::json!({ "secret_id": i.secret_id, "version": i.version, "wrapped_dek": B64.encode(b) })
            })
            .collect();
        serde_json::json!({ "keys": keys })
    }

    #[test]
    fn an_answer_is_taken_whole_and_in_the_order_asked() {
        let asked = [item(1), item(2)];
        let body = |v: serde_json::Value| v.to_string().into_bytes();
        let keys = parse(&body(answer(&[item(2), item(1)], LINK_WRAP_LEN)), &asked).unwrap();
        assert_eq!((keys[0][9], keys[1][9]), (1, 2));
        for bad in [
            answer(&[item(1)], LINK_WRAP_LEN),
            answer(&[item(1), item(3)], LINK_WRAP_LEN),
            answer(&asked, LINK_WRAP_LEN - 1),
            serde_json::json!({}),
        ] {
            assert!(parse(&body(bad), &asked).is_err());
        }
        let full = vec![item(1); MAX_READ];
        assert!(body(answer(&full, LINK_WRAP_LEN)).len() < MAX_ANSWER);
    }

    #[tokio::test]
    async fn asks_the_gateway_and_tells_a_refusal_from_an_answer() {
        let server = MockServer::start().await;
        let org = Uuid::from_u128(7);
        Mock::given(method("POST"))
            .and(path("/base/internal/v1/service-account-reads/rewrap"))
            .and(header("authorization", "Bearer service-token"))
            .and(header(ORG_HEADER, org.to_string().as_str()))
            .and(body_partial_json(
                serde_json::json!({ "token": "job-token", "public_key": "cHVi" }),
            ))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(answer(&[item(1)], LINK_WRAP_LEN)),
            )
            .mount(&server)
            .await;
        let gateway = GatewayReadRewrap::new(
            &format!("{}/base/", server.uri()),
            &SecretString::from("service-token"),
        )
        .unwrap();
        let ask = |public_key: &str| ReadAsk {
            org_id: org,
            token: SecretString::from("job-token"),
            public_key: public_key.to_owned(),
            items: vec![item(1)],
        };
        assert_eq!(gateway.rewrap(ask("cHVi")).await.unwrap().len(), 1);
        assert_eq!(
            gateway.rewrap(ask("b3RoZXI")).await.unwrap_err(),
            RewrapError::Unavailable
        );
    }

    #[tokio::test]
    async fn an_export_names_itself_and_its_versions_and_never_a_key() {
        let server = MockServer::start().await;
        let (org, export) = (Uuid::from_u128(7), Uuid::from_u128(9));
        Mock::given(method("POST"))
            .and(path(format!(
                "/internal/v1/workspace-exports/{export}/rewrap"
            )))
            .and(header("authorization", "Bearer service-token"))
            .and(header(ORG_HEADER, org.to_string().as_str()))
            .and(wiremock::matchers::body_json(
                serde_json::json!({ "items": [item(1)] }),
            ))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(answer(&[item(1)], LINK_WRAP_LEN)),
            )
            .mount(&server)
            .await;
        let gateway =
            GatewayReadRewrap::new(&server.uri(), &SecretString::from("service-token")).unwrap();
        let keys = gateway.rewrap_export(org, export, vec![item(1)]).await;
        assert_eq!(keys.unwrap().len(), 1);
        let other = gateway.rewrap_export(org, org, vec![item(1)]).await;
        assert!(matches!(other, Err(RewrapError::Unavailable)));
    }
}
