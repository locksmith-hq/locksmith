//! First-use pinning (owner decision GW-2, change g2-zero-config-bindings): in the shared
//! gateway, a granted secret with no binding at all is bound to the `https` origin of its first
//! relay, so nobody has to write a binding by hand.
//!
//! The relay pins only after the grant, the address guard and the `relay.attempt` event, and
//! before anything is decrypted. The control plane's route is create-only
//! (`POST /internal/v1/gateway/org-bindings/pin`): a secret that already has a binding keeps it,
//! and the answer is the stored relay binding either way. The relay sends the secret only when
//! that answer is the candidate it asked for, so a pin can never widen a binding and concurrent
//! pins from several instances end with the one the database kept.

use serde::Serialize;
use url::Url;
use uuid::Uuid;

use crate::config::Binding;
use crate::decrypt::{BoxFuture, ControlPlane};

const PATH: &str = "internal/v1/gateway/org-bindings/pin";
const MAX_RESPONSE: usize = 16 * 1024;

/// The header a pinned secret goes in, and its value.
pub const DEFAULT_HEADER: &str = "Authorization";
pub const DEFAULT_TEMPLATE: &str = "Bearer {secret}";

/// Why a pin did not give a binding. Carries no body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinError {
    /// The control plane refused: the secret is bound for another kind, or not the org's.
    Refused,
    /// The secret is in a production environment: only an owner or admin binds it.
    Production,
    /// No usable answer.
    Unavailable,
}

/// Where first-use pins are written.
pub trait BindingPinner: Send + Sync {
    /// Pin `candidate` for `agent_id`'s relay; the secret's stored relay binding.
    fn pin(&self, agent_id: Uuid, candidate: &Binding) -> BoxFuture<'_, Result<Binding, PinError>>;
}

/// The binding a first relay to `url` would pin: its `https` origin, with the default header and
/// template. `None` for anything but `https` with a host and no credentials.
pub fn candidate(secret_id: Uuid, url: &Url) -> Option<Binding> {
    if url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    Some(Binding {
        secret_id,
        origin: url.origin().ascii_serialization(),
        header: DEFAULT_HEADER.to_owned(),
        template: DEFAULT_TEMPLATE.to_owned(),
        allow_private_hosts: false,
        first_use: true,
        ..Binding::default()
    })
}

#[derive(Serialize)]
struct PinBody<'a> {
    agent_id: Uuid,
    secret_id: Uuid,
    origin: &'a str,
    header: &'a str,
    template: &'a str,
}

impl BindingPinner for ControlPlane {
    fn pin(&self, agent_id: Uuid, candidate: &Binding) -> BoxFuture<'_, Result<Binding, PinError>> {
        let body = serde_json::to_vec(&PinBody {
            agent_id,
            secret_id: candidate.secret_id,
            origin: &candidate.origin,
            header: &candidate.header,
            template: &candidate.template,
        });
        Box::pin(async move {
            let body = body.map_err(|_| PinError::Unavailable)?;
            let (status, resp) = self
                .internal_post_json(PATH, body, MAX_RESPONSE)
                .await
                .map_err(|_| PinError::Unavailable)?;
            match status {
                200 => {}
                400 | 409 => return Err(PinError::Refused),
                403 => return Err(PinError::Production),
                _ => return Err(PinError::Unavailable),
            }
            let mut stored: Binding =
                serde_json::from_slice(&resp).map_err(|_| PinError::Unavailable)?;
            // As every binding the shared gateway reads: never a private address.
            stored.allow_private_hosts = false;
            stored.first_use = true;
            Ok(stored)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn secret() -> Uuid {
        Uuid::from_u128(7)
    }

    #[test]
    fn candidate_is_the_https_origin_with_the_default_header() {
        let url = Url::parse("https://API.example.com:8443/v1/x?y=1").unwrap();
        let b = candidate(secret(), &url).unwrap();
        assert_eq!(b.origin, "https://api.example.com:8443");
        assert_eq!(b.header, "Authorization");
        assert_eq!(b.template, "Bearer {secret}");
        assert!(!b.allow_private_hosts);
        assert!(b.first_use, "a pin never reaches internal hosts");
        let default_port = Url::parse("https://api.example.com:443/").unwrap();
        assert_eq!(
            candidate(secret(), &default_port).unwrap().origin,
            "https://api.example.com"
        );
    }

    #[test]
    fn candidate_refuses_plain_http_and_credentials() {
        for u in ["http://api.example.com/", "https://u:p@api.example.com/"] {
            assert!(
                candidate(secret(), &Url::parse(u).unwrap()).is_none(),
                "{u}"
            );
        }
    }

    fn control_plane(uri: &str, org: Uuid) -> ControlPlane {
        ControlPlane::new(uri.parse().unwrap(), org, "t".repeat(32).into()).unwrap()
    }

    #[tokio::test]
    async fn pins_through_the_control_plane_and_never_allows_private_hosts() {
        let cp = MockServer::start().await;
        let org = Uuid::from_u128(1);
        let agent = Uuid::from_u128(2);
        let c = candidate(secret(), &Url::parse("https://api.example.com/x").unwrap()).unwrap();
        Mock::given(method("POST"))
            .and(path("/internal/v1/gateway/org-bindings/pin"))
            .and(header("x-locksmith-org", org.to_string().as_str()))
            .and(body_json(serde_json::json!({
                "agent_id": agent, "secret_id": secret(), "origin": "https://api.example.com",
                "header": "Authorization", "template": "Bearer {secret}",
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "secret_id": secret(), "origin": "https://api.example.com",
                "header": "Authorization", "template": "Bearer {secret}",
            })))
            .expect(1)
            .mount(&cp)
            .await;
        let stored = control_plane(&cp.uri(), org).pin(agent, &c).await.unwrap();
        assert_eq!(stored, c);
    }

    #[tokio::test]
    async fn a_refusal_or_a_bad_answer_is_an_error() {
        let cp = MockServer::start().await;
        let c = candidate(secret(), &Url::parse("https://api.example.com/").unwrap()).unwrap();
        for (status, want) in [
            (409, PinError::Refused),
            (400, PinError::Refused),
            (403, PinError::Production),
            (503, PinError::Unavailable),
        ] {
            cp.reset().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(status))
                .mount(&cp)
                .await;
            let got = control_plane(&cp.uri(), Uuid::from_u128(1))
                .pin(Uuid::from_u128(2), &c)
                .await;
            assert_eq!(got, Err(want), "{status}");
        }
        cp.reset().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string("{\"nope\":1}"))
            .mount(&cp)
            .await;
        let got = control_plane(&cp.uri(), Uuid::from_u128(1))
            .pin(Uuid::from_u128(2), &c)
            .await;
        assert_eq!(got, Err(PinError::Unavailable));
    }
}
