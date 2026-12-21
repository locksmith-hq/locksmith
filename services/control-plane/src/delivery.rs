//! Deliveries: a body sent to a destination a workspace saved, with that destination's credential (a sealed secret).
//!
//! This API cannot open a value, so the gateway sends it: `POST /internal/v1/deliveries/{delivery_id}/send` with the
//! gateway service token, the org header and the body. The gateway reads the destination back from this API
//! (`GET /internal/v1/deliveries/{delivery_id}/spec`): its URL, and the secret version and header that sign in. The
//! open build serves no spec, so it has nothing to deliver; a paid build serves one per audit stream destination and
//! sends its batches through [`Deliverer`].
//!
//! [`GatewayDeliverer`] is the HTTP client. A failure is a static label, never response text.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use reqwest::{StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use uuid::Uuid;

use crate::share_rewrap::ORG_HEADER;

/// Largest answer read from the gateway.
const MAX_ANSWER: usize = 4 * 1024;

/// One body to send. `headers` go on as they are: only `content-type` and `locksmith-*` names reach the destination.
pub struct Delivery {
    pub org_id: Uuid,
    pub delivery_id: Uuid,
    pub body: Vec<u8>,
    pub headers: Vec<(&'static str, String)>,
}

/// What came of it: the destination's HTTP status, or a short code when none came (`not_found`, `decrypt`,
/// `egress_denied`, `unreachable`, `timeout`, `spec`, or `gateway_unavailable` when the gateway did not answer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivered {
    Status(u16),
    Failed(String),
}

impl Delivered {
    pub fn ok(&self) -> bool {
        matches!(self, Self::Status(s) if (200..300).contains(s))
    }
}

pub type DeliverFuture<'a> = Pin<Box<dyn Future<Output = Delivered> + Send + 'a>>;

/// The gateway's status and body, or `None` when it did not answer in time.
pub type CallFuture<'a> = Pin<Box<dyn Future<Output = Option<(u16, Vec<u8>)>> + Send + 'a>>;

/// Sends one body through the gateway.
pub trait Deliverer: Send + Sync {
    fn deliver(&self, d: Delivery) -> DeliverFuture<'_>;

    /// `POST /internal/v1/{path}` for `org_id`: for a route that a private build added to its gateway. The gateway
    /// reads what the call is about back from this API, so the call only names it.
    fn call<'a>(&'a self, org_id: Uuid, path: &'a [&'a str], within: Duration) -> CallFuture<'a> {
        let _ = (org_id, path, within);
        Box::pin(async { None })
    }
}

#[derive(Deserialize)]
struct Answer {
    delivery_id: Uuid,
    #[serde(default)]
    status: Option<u16>,
    #[serde(default)]
    error: Option<String>,
}

/// A code the gateway may answer with: `[a-z_]{1,40}`.
fn is_code(s: &str) -> bool {
    (1..=40).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

/// Parse a `200` answer for `delivery_id`.
pub fn parse(body: &[u8], delivery_id: Uuid) -> Delivered {
    let malformed = || Delivered::Failed("gateway_malformed".into());
    let Ok(a) = serde_json::from_slice::<Answer>(body) else {
        return malformed();
    };
    if a.delivery_id != delivery_id {
        return malformed();
    }
    match (a.status, a.error) {
        (Some(s), None) if (100..=599).contains(&s) => Delivered::Status(s),
        (None, Some(e)) if is_code(&e) => Delivered::Failed(e),
        _ => malformed(),
    }
}

/// Asks the gateway over HTTP. No `Debug`/`Clone`: it holds the service token.
pub struct GatewayDeliverer {
    client: reqwest::Client,
    base: Url,
    token: SecretString,
}

impl GatewayDeliverer {
    /// `url` is the gateway's base URL; `token` the gateway service token.
    pub fn new(url: &str, token: &SecretString) -> Result<Self, crate::sync_run::RunError> {
        use crate::sync_run::RunError;
        let client = ls_http::builder()
            .map_err(|_| RunError::Setup)?
            .connect_timeout(Duration::from_secs(3))
            // The gateway gives the destination 10 s.
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|_| RunError::Setup)?;
        let base = Url::parse(url).map_err(|_| RunError::Setup)?;
        Ok(Self {
            client,
            base,
            token: SecretString::from(token.expose_secret().to_owned()),
        })
    }

    fn url(&self, path: &[&str]) -> Option<Url> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .ok()?
            .pop_if_empty()
            .extend(["internal", "v1"])
            .extend(path);
        Some(url)
    }
}

impl Deliverer for GatewayDeliverer {
    fn deliver(&self, d: Delivery) -> DeliverFuture<'_> {
        Box::pin(async move {
            let unavailable = || Delivered::Failed("gateway_unavailable".into());
            let id = d.delivery_id.to_string();
            let Some(url) = self.url(&["deliveries", &id, "send"]) else {
                return unavailable();
            };
            let mut call = self
                .client
                .post(url)
                .bearer_auth(self.token.expose_secret())
                .header(ORG_HEADER, d.org_id.to_string())
                .body(d.body);
            for (k, v) in d.headers {
                call = call.header(k, v);
            }
            let Ok(mut resp) = call.send().await else {
                return unavailable();
            };
            if resp.status() != StatusCode::OK {
                return unavailable();
            }
            match read(&mut resp).await {
                Ok(Some(body)) => parse(&body, d.delivery_id),
                Ok(None) => Delivered::Failed("gateway_malformed".into()),
                Err(_) => unavailable(),
            }
        })
    }

    fn call<'a>(&'a self, org_id: Uuid, path: &'a [&'a str], within: Duration) -> CallFuture<'a> {
        Box::pin(async move {
            let mut resp = self
                .client
                .post(self.url(path)?)
                .timeout(within)
                .bearer_auth(self.token.expose_secret())
                .header(ORG_HEADER, org_id.to_string())
                .send()
                .await
                .ok()?;
            let body = read(&mut resp).await.ok()??;
            Some((resp.status().as_u16(), body))
        })
    }
}

/// The answer's body, or `None` when it is longer than any answer of ours.
async fn read(resp: &mut reqwest::Response) -> reqwest::Result<Option<Vec<u8>>> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if body.len() + chunk.len() > MAX_ANSWER {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_000000000001);

    #[test]
    fn parses_an_answer_and_refuses_odd_ones() {
        let ok = serde_json::json!({ "delivery_id": ID, "status": 202 });
        assert_eq!(parse(ok.to_string().as_bytes(), ID), Delivered::Status(202));
        assert!(Delivered::Status(202).ok());
        assert!(!Delivered::Status(401).ok());
        let failed = serde_json::json!({ "delivery_id": ID, "error": "egress_denied" });
        assert_eq!(
            parse(failed.to_string().as_bytes(), ID),
            Delivered::Failed("egress_denied".into())
        );
        for bad in [
            serde_json::json!({ "delivery_id": Uuid::nil(), "status": 200 }),
            serde_json::json!({ "delivery_id": ID, "error": "Not A Code" }),
            serde_json::json!({ "delivery_id": ID }),
            serde_json::json!({ "delivery_id": ID, "status": 99 }),
        ] {
            assert_eq!(
                parse(bad.to_string().as_bytes(), ID),
                Delivered::Failed("gateway_malformed".into())
            );
        }
    }

    #[tokio::test]
    async fn a_call_carries_the_token_and_the_org() {
        use wiremock::matchers::{header, method, path};
        let gateway = wiremock::MockServer::start().await;
        wiremock::Mock::given(method("POST"))
            .and(path("/internal/v1/things/a%2Fb/run"))
            .and(header("authorization", "Bearer t"))
            .and(header(ORG_HEADER, ID.to_string()))
            .respond_with(wiremock::ResponseTemplate::new(409).set_body_string("{}"))
            .mount(&gateway)
            .await;
        let g = GatewayDeliverer::new(&gateway.uri(), &SecretString::from("t")).unwrap();
        let within = Duration::from_secs(2);
        // An id is one segment whatever it holds.
        assert_eq!(
            g.call(ID, &["things", "a/b", "run"], within).await,
            Some((409, b"{}".to_vec()))
        );
        drop(gateway);
        let gone = GatewayDeliverer::new("http://127.0.0.1:1", &SecretString::from("t")).unwrap();
        assert_eq!(gone.call(ID, &["things"], within).await, None);
    }

    #[test]
    fn the_url_names_the_delivery() {
        let g = GatewayDeliverer::new("http://gw:8080/", &SecretString::from("t")).unwrap();
        assert_eq!(
            g.url(&["deliveries", &ID.to_string(), "send"])
                .unwrap()
                .as_str(),
            format!("http://gw:8080/internal/v1/deliveries/{ID}/send")
        );
    }
}
