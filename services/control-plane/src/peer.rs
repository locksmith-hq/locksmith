//! How this API calls the two services behind it, the gateway and the core: with that service's token, a connect
//! timeout, an answer read only up to a size, and one log line for a call that failed.
//!
//! Each call has its own module, with a trait for it and its own error ([`from_peer`] makes one from a [`PeerError`]).
//! Nothing here logs or returns a token or an answer's body.

use std::time::Duration;

use reqwest::{Method, RequestBuilder, Response, StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use uuid::Uuid;

use crate::seal_keys::CoreConfig;
use crate::share_rewrap::ORG_HEADER;

const CONNECT: Duration = Duration::from_secs(3);

/// Why a call gave no answer to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerError {
    /// The client could not be built or the URL could not be formed.
    Setup,
    /// The service did not answer, or answered with an error status.
    Unavailable,
    /// The answer is larger than any this call gives.
    Malformed,
}

/// Turns a [`PeerError`] into a call's own error, for one with the same three cases.
macro_rules! from_peer {
    ($error:ty) => {
        impl From<$crate::peer::PeerError> for $error {
            fn from(e: $crate::peer::PeerError) -> Self {
                match e {
                    $crate::peer::PeerError::Setup => Self::Setup,
                    $crate::peer::PeerError::Unavailable => Self::Unavailable,
                    $crate::peer::PeerError::Malformed => Self::Malformed,
                }
            }
        }
    };
}
pub(crate) use from_peer;

/// `base` with `path` after it, each part encoded as one segment.
pub(crate) fn with_path(base: &Url, path: &[&str]) -> Option<Url> {
    let mut url = base.clone();
    url.path_segments_mut().ok()?.pop_if_empty().extend(path);
    Some(url)
}

/// One of the services behind this API. No `Debug`/`Clone`: it holds the service's token.
pub struct Peer {
    name: &'static str,
    client: reqwest::Client,
    base: Url,
    token: SecretString,
}

impl Peer {
    /// The gateway's internal routes: `url` is its base URL (`LOCKSMITH_GATEWAY_URL`), `token` the gateway service
    /// token. A call that takes longer than `within` is given up.
    pub fn gateway(url: &str, token: &SecretString, within: Duration) -> Result<Self, PeerError> {
        Self::new("gateway", url, &["internal", "v1"], token, within)
    }

    /// The core's routes, with its service token.
    pub fn core(config: &CoreConfig, within: Duration) -> Result<Self, PeerError> {
        Self::new("core", &config.url, &["v1"], &config.service_token, within)
    }

    fn new(
        name: &'static str,
        url: &str,
        root: &[&str],
        token: &SecretString,
        within: Duration,
    ) -> Result<Self, PeerError> {
        let client = ls_http::builder()
            .map_err(|_| PeerError::Setup)?
            .connect_timeout(CONNECT)
            .timeout(within)
            .build()
            .map_err(|_| PeerError::Setup)?;
        let base = Url::parse(url).map_err(|_| PeerError::Setup)?;
        Ok(Self {
            name,
            client,
            base: with_path(&base, root).ok_or(PeerError::Setup)?,
            token: SecretString::from(token.expose_secret().to_owned()),
        })
    }

    /// `call` names the request in the logs; `path` comes after the service's root.
    pub fn get(&self, call: &'static str, path: &[&str]) -> Result<Call, PeerError> {
        self.call(Method::GET, call, path)
    }

    /// As [`Peer::get`].
    pub fn post(&self, call: &'static str, path: &[&str]) -> Result<Call, PeerError> {
        self.call(Method::POST, call, path)
    }

    fn call(&self, method: Method, call: &'static str, path: &[&str]) -> Result<Call, PeerError> {
        let url = with_path(&self.base, path).ok_or(PeerError::Setup)?;
        Ok(Call {
            peer: self.name,
            call,
            request: self
                .client
                .request(method, url)
                .bearer_auth(self.token.expose_secret()),
        })
    }
}

/// A request that is not sent yet.
#[must_use]
pub struct Call {
    peer: &'static str,
    call: &'static str,
    request: RequestBuilder,
}

impl Call {
    /// The org the call acts for.
    pub fn org(self, org_id: Uuid) -> Self {
        self.with(|r| r.header(ORG_HEADER, org_id.to_string()))
    }

    pub fn json(self, body: &impl Serialize) -> Self {
        self.with(|r| r.json(body))
    }

    /// Anything else a request takes.
    pub fn with(self, change: impl FnOnce(RequestBuilder) -> RequestBuilder) -> Self {
        Self {
            request: change(self.request),
            ..self
        }
    }

    /// Sends it. Any status is an answer.
    pub async fn send(self) -> Result<Answer, PeerError> {
        let Self {
            peer,
            call,
            request,
        } = self;
        match request.send().await {
            Ok(response) => Ok(Answer {
                peer,
                call,
                response,
            }),
            Err(e) => {
                ls_service::telemetry::call_unanswered(peer, call, ls_http::error_type(&e));
                Err(PeerError::Unavailable)
            }
        }
    }

    /// Sends it and reads the body of a `200`, at most `max` bytes. Any other status is refused.
    pub async fn ok(self, max: usize) -> Result<Vec<u8>, PeerError> {
        let answer = self.send().await?;
        if answer.status() != StatusCode::OK {
            return Err(answer.refused());
        }
        answer.read(max).await
    }
}

/// An answer whose body is not read yet.
pub struct Answer {
    peer: &'static str,
    call: &'static str,
    response: Response,
}

impl Answer {
    pub fn status(&self) -> StatusCode {
        self.response.status()
    }

    /// Logs a status this call does not expect.
    pub fn refused(&self) -> PeerError {
        ls_service::telemetry::call_refused(self.peer, self.call, self.status().as_u16());
        PeerError::Unavailable
    }

    /// The body, at most `max` bytes.
    pub async fn read(self, max: usize) -> Result<Vec<u8>, PeerError> {
        ls_http::read_capped(self.response, max)
            .await
            .map_err(|e| match e {
                ls_http::CapError::TooLarge => PeerError::Malformed,
                ls_http::CapError::Transport => {
                    ls_service::telemetry::call_unanswered(self.peer, self.call, "body");
                    PeerError::Unavailable
                }
            })
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::future::Future;

    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::any};

    use super::*;

    /// What a service behind this API is asked, as `POST /path`. `ask` makes the call to the base URL it is given, once
    /// for each way a setting may end. The service refuses, and the call must say so.
    pub(crate) async fn asked<F, T, E>(ask: impl Fn(String, SecretString) -> F) -> String
    where
        F: Future<Output = Result<T, E>>,
    {
        let mut seen = Vec::new();
        for end in ["", "/"] {
            let service = MockServer::start().await;
            Mock::given(any())
                .respond_with(ResponseTemplate::new(503))
                .mount(&service)
                .await;
            let base = format!("{}{end}", service.uri());
            assert!(ask(base, SecretString::from("t")).await.is_err());
            let requests = service.received_requests().await.unwrap();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].headers["authorization"], "Bearer t");
            seen.push(format!("{} {}", requests[0].method, requests[0].url.path()));
        }
        assert_eq!(seen[0], seen[1]);
        seen.remove(0)
    }

    #[tokio::test]
    async fn an_answer_is_read_only_up_to_its_size() {
        let service = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_string("12345"))
            .mount(&service)
            .await;
        let peer = Peer::gateway(
            &service.uri(),
            &SecretString::from("t"),
            Duration::from_secs(5),
        )
        .unwrap();
        let ask = || peer.get("test", &["a"]).unwrap();
        assert_eq!(ask().ok(5).await.unwrap(), b"12345");
        assert_eq!(ask().ok(4).await.unwrap_err(), PeerError::Malformed);
    }

    #[test]
    fn a_base_that_is_no_address_is_refused() {
        let peer = |url| Peer::gateway(url, &SecretString::from("t"), Duration::from_secs(5));
        assert_eq!(peer("not a url").err(), Some(PeerError::Setup));
        assert_eq!(peer("mailto:a@b").err(), Some(PeerError::Setup));
    }
}
