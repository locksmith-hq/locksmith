//! Asks the gateway what a saved database's user can do (`POST /internal/v1/database-checks/{secret_id}/run`, the
//! gateway service token, the org header). The request names only the secret: the gateway reads the binding back from
//! this API, signs in as an agent's query would, and answers with rights and counts or a fixed reason.
//!
//! [`DatabaseCheck`] is that dependency; [`GatewayDatabaseCheck`] is the HTTP client. Nothing here logs or returns a
//! token or a response body: a failure is a static label.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use reqwest::{StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::share_rewrap::ORG_HEADER;

/// Largest answer read: a few flags and counts.
const MAX_ANSWER: usize = 16 * 1024;

/// What the saved user of a database may do, as the database says it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DatabaseAccount {
    /// The user is itself a superuser. The `query_database` tool refuses it.
    pub superuser: bool,
    /// May switch to a role that is a superuser. The `query_database` tool does not refuse it.
    pub become_superuser: bool,
    /// May make users and change their rights.
    pub create_role: bool,
    /// May make databases.
    pub create_db: bool,
    /// Row-level security does not hold it back.
    pub bypass_rls: bool,
    pub replication: bool,
    /// May read or write the server's files or run its programs.
    pub server_files: bool,
    /// Tables and views it can read, at least one column of each.
    pub readable: u64,
    /// Tables and views it can change, or owns.
    pub writable: u64,
}

/// What the check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Account(DatabaseAccount),
    /// The gateway did not get in: its fixed reason (`unreachable`, `sign_in_refused`...).
    Failed(String),
}

/// Why no answer came back at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckError {
    /// The client could not be built or the URL could not be formed.
    Setup,
    /// The gateway did not answer, or answered with a status other than 200.
    Unavailable,
    /// The gateway answered 200 with something that is not a check's answer.
    Malformed,
}

impl CheckError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Setup => "database_check_setup",
            Self::Unavailable => "database_check_unavailable",
            Self::Malformed => "database_check_malformed",
        }
    }
}

pub type CheckFuture<'a> = Pin<Box<dyn Future<Output = Result<Outcome, CheckError>> + Send + 'a>>;

/// Signs in to the database bound to a secret and says what its user can do.
pub trait DatabaseCheck: Send + Sync {
    fn run(&self, org_id: Uuid, secret_id: Uuid) -> CheckFuture<'_>;
}

#[derive(Deserialize)]
struct Wire {
    secret_id: Uuid,
    #[serde(default)]
    account: Option<DatabaseAccount>,
    #[serde(default)]
    error: Option<String>,
}

/// Parse a `200` answer for `secret_id`.
fn parse(body: &[u8], secret_id: Uuid) -> Result<Outcome, CheckError> {
    let w: Wire = serde_json::from_slice(body).map_err(|_| CheckError::Malformed)?;
    if w.secret_id != secret_id {
        return Err(CheckError::Malformed);
    }
    match (w.account, w.error) {
        (Some(account), None) => Ok(Outcome::Account(account)),
        (None, Some(e))
            if !e.is_empty()
                && e.len() <= 40
                && e.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') =>
        {
            Ok(Outcome::Failed(e))
        }
        _ => Err(CheckError::Malformed),
    }
}

/// Asks the gateway over HTTP. No `Debug`/`Clone`: it holds the service token.
pub struct GatewayDatabaseCheck {
    client: reqwest::Client,
    base: Url,
    token: SecretString,
}

impl GatewayDatabaseCheck {
    /// `url` is the gateway's base URL; `token` the gateway service token.
    pub fn new(url: &str, token: &SecretString) -> Result<Self, CheckError> {
        let client = ls_http::builder()
            .map_err(|_| CheckError::Setup)?
            .connect_timeout(Duration::from_secs(3))
            // The gateway gives a check 20 seconds.
            .timeout(Duration::from_secs(25))
            .build()
            .map_err(|_| CheckError::Setup)?;
        Ok(Self {
            client,
            base: Url::parse(url).map_err(|_| CheckError::Setup)?,
            token: SecretString::from(token.expose_secret().to_owned()),
        })
    }

    fn url(&self, secret_id: Uuid) -> Result<Url, CheckError> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| CheckError::Setup)?
            .pop_if_empty()
            .extend([
                "internal",
                "v1",
                "database-checks",
                &secret_id.to_string(),
                "run",
            ]);
        Ok(url)
    }
}

impl DatabaseCheck for GatewayDatabaseCheck {
    fn run(&self, org_id: Uuid, secret_id: Uuid) -> CheckFuture<'_> {
        Box::pin(async move {
            let unanswered = |e: reqwest::Error| {
                ls_service::telemetry::call_unanswered(
                    "gateway",
                    "database_check",
                    ls_http::error_type(&e),
                );
                CheckError::Unavailable
            };
            let resp = self
                .client
                .post(self.url(secret_id)?)
                .bearer_auth(self.token.expose_secret())
                .header(ORG_HEADER, org_id.to_string())
                .send()
                .await
                .map_err(unanswered)?;
            if resp.status() != StatusCode::OK {
                let status = resp.status().as_u16();
                ls_service::telemetry::call_refused("gateway", "database_check", status);
                return Err(CheckError::Unavailable);
            }
            let bytes = resp.bytes().await.map_err(unanswered)?;
            if bytes.len() > MAX_ANSWER {
                return Err(CheckError::Malformed);
            }
            parse(&bytes, secret_id)
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    const SECRET: Uuid = Uuid::from_u128(0x0198_c0de_0000_7000_8000_0000_0000_0001);
    const ORG: Uuid = Uuid::from_u128(0x0198_c0de_0000_7000_8000_0000_0000_0002);

    fn account() -> serde_json::Value {
        json!({ "superuser": false, "become_superuser": false, "create_role": false, "create_db": false,
                "bypass_rls": false, "replication": false, "server_files": false, "readable": 3, "writable": 0 })
    }

    async fn answered(status: u16, body: serde_json::Value) -> Result<Outcome, CheckError> {
        let gateway = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/internal/v1/database-checks/{SECRET}/run")))
            .and(header(ORG_HEADER, ORG.to_string().as_str()))
            .and(header("authorization", "Bearer test-only-token"))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(&gateway)
            .await;
        let token = SecretString::from("test-only-token");
        let check = GatewayDatabaseCheck::new(&gateway.uri(), &token)?;
        check.run(ORG, SECRET).await
    }

    #[tokio::test]
    async fn an_answer_is_rights_or_a_reason_and_nothing_else() {
        let Ok(Outcome::Account(a)) =
            answered(200, json!({ "secret_id": SECRET, "account": account() })).await
        else {
            panic!("rights expected");
        };
        assert_eq!((a.readable, a.writable), (3, 0));
        assert_eq!(
            answered(200, json!({ "secret_id": SECRET, "error": "unreachable" })).await,
            Ok(Outcome::Failed("unreachable".to_owned()))
        );
        for odd in [
            json!({ "secret_id": ORG, "account": account() }),
            json!({ "secret_id": SECRET }),
            json!({ "secret_id": SECRET, "error": "FATAL: role \"x\"" }),
            json!({ "secret_id": SECRET, "error": "unreachable", "account": account() }),
            json!("x".repeat(MAX_ANSWER)),
        ] {
            assert_eq!(answered(200, odd).await, Err(CheckError::Malformed));
        }
        // A gateway older than this check.
        assert_eq!(answered(404, json!({})).await, Err(CheckError::Unavailable));
    }

    #[tokio::test]
    async fn no_gateway_is_no_answer() {
        let token = SecretString::from("test-only-token");
        let check = GatewayDatabaseCheck::new("http://127.0.0.1:1", &token).unwrap();
        assert_eq!(check.run(ORG, SECRET).await, Err(CheckError::Unavailable));
        assert!(GatewayDatabaseCheck::new("no url", &token).is_err());
    }
}
