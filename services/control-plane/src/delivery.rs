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

use secrecy::SecretString;
use serde::Deserialize;
use uuid::Uuid;

use crate::peer::{Peer, PeerError};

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
pub struct GatewayDeliverer(Peer);

impl GatewayDeliverer {
    /// `url` is the gateway's base URL; `token` the gateway service token.
    pub fn new(url: &str, token: &SecretString) -> Result<Self, crate::sync_run::RunError> {
        // The gateway gives the destination 10 s.
        Ok(Self(Peer::gateway(url, token, Duration::from_secs(20))?))
    }

    async fn send(&self, d: Delivery) -> Result<Vec<u8>, PeerError> {
        let path = ["deliveries", &d.delivery_id.to_string(), "send"];
        let call = self.0.post("delivery_send", &path)?.org(d.org_id);
        call.with(|r| {
            d.headers
                .into_iter()
                .fold(r.body(d.body), |r, (k, v)| r.header(k, v))
        })
        .ok(MAX_ANSWER)
        .await
    }
}

impl Deliverer for GatewayDeliverer {
    fn deliver(&self, d: Delivery) -> DeliverFuture<'_> {
        Box::pin(async move {
            let id = d.delivery_id;
            match self.send(d).await {
                Ok(body) => parse(&body, id),
                Err(PeerError::Malformed) => Delivered::Failed("gateway_malformed".into()),
                Err(_) => Delivered::Failed("gateway_unavailable".into()),
            }
        })
    }

    fn call<'a>(&'a self, org_id: Uuid, path: &'a [&'a str], within: Duration) -> CallFuture<'a> {
        Box::pin(async move {
            let call = self.0.post("private_route", path).ok()?.org(org_id);
            let answer = call.with(|r| r.timeout(within)).send().await.ok()?;
            let status = answer.status().as_u16();
            Some((status, answer.read(MAX_ANSWER).await.ok()?))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share_rewrap::ORG_HEADER;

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

    #[tokio::test]
    async fn asks_for_the_delivery() {
        let asked = crate::peer::testing::asked(|url, token| async move {
            let delivery = Delivery {
                org_id: Uuid::from_u128(7),
                delivery_id: ID,
                body: Vec::new(),
                headers: Vec::new(),
            };
            match GatewayDeliverer::new(&url, &token)
                .unwrap()
                .deliver(delivery)
                .await
            {
                Delivered::Status(status) => Ok(status),
                Delivered::Failed(code) => Err(code),
            }
        })
        .await;
        assert_eq!(asked, format!("POST /internal/v1/deliveries/{ID}/send"));
    }
}
