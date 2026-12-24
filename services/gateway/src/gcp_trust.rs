//! The `gcp-impersonation` sign-in of a sync to Google Cloud: no key is stored. The customer makes a service account
//! and lets this gateway's own Google identity create tokens for it (the Service Account Token Creator role). For
//! each run the gateway takes a token of its own ([`own_token`]) and asks the IAM Credentials API for a fifteen-minute
//! token of the customer's account.
//!
//! Google has no external id, so the account's name carries one: it must end with a suffix derived from the run's own
//! workspace ([`ls_providers::gcp::account_suffix`]). Another workspace that learns the account's address cannot use
//! it (the confused-deputy guard).
//!
//! The gateway's own identity, the first there is: the credentials file `GOOGLE_APPLICATION_CREDENTIALS` names (a
//! service account's key, or an external account that federates the gateway's AWS identity), the same JSON in
//! `LOCKSMITH_GATEWAY_GCP_CREDENTIALS`, or the metadata server (Compute Engine, GKE, Cloud Run). Errors are fixed
//! slugs; no Google text and no credential reaches a log.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use ls_providers::AuthContext;
use ls_proxy::aws::sigv4;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::aws_role::{Env, ProcessEnv};
use crate::gcp_key::{self, GoogleEndpoints, SCOPE};
use crate::oauth_broker::token_request;

pub const METHOD: &str = ls_providers::gcp::IMPERSONATION;
/// The connection's field.
pub const FIELD: &str = ls_providers::gcp::ACCOUNT_FIELD;
pub const ENV_CREDENTIALS: &str = "LOCKSMITH_GATEWAY_GCP_CREDENTIALS";
const ENV_CREDENTIALS_FILE: &str = "GOOGLE_APPLICATION_CREDENTIALS";
/// How long a service account's token lives: a run takes under a minute, and an agent's next call gets a new one.
pub(crate) const LIFETIME_SECS: i64 = 900;
/// How long the gateway's own token is used again, at most. One made here lasts longer than this.
const OWN_TOKEN_FOR: Duration = Duration::from_secs(600);
/// The metadata server hands out a token it has had for a while: this long before its end it is not used again.
const OWN_TOKEN_MARGIN: Duration = Duration::from_secs(60);
const MAX_ANSWER: usize = 64 * 1024;

type Cached = Option<(Zeroizing<String>, tokio::time::Instant)>;

/// How the gateway proves its own Google identity.
#[derive(Clone)]
pub struct GcpTrust {
    pub env: Arc<dyn Env>,
    pub google: GoogleEndpoints,
    own: Arc<Mutex<Cached>>,
}

impl Default for GcpTrust {
    fn default() -> Self {
        Self::new(Arc::new(ProcessEnv), GoogleEndpoints::default())
    }
}

impl GcpTrust {
    pub fn new(env: Arc<dyn Env>, google: GoogleEndpoints) -> Self {
        Self {
            env,
            google,
            own: Arc::default(),
        }
    }
}

/// An external account of AWS (what `gcloud iam workload-identity-pools create-cred-config --aws` writes). Its own
/// URLs are not used: the calls go to Google's fixed addresses.
#[derive(Deserialize)]
struct ExternalAccount {
    audience: String,
    subject_token_type: String,
    service_account_impersonation_url: String,
}

const AWS_TOKEN_TYPE: &str = "urn:ietf:params:aws:token-type:aws4_request";

async fn read(resp: reqwest::Response) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let mut resp = resp;
    let mut out = Zeroizing::new(Vec::new());
    while let Some(chunk) = resp.chunk().await.map_err(|_| "transient")? {
        if out.len() + chunk.len() > MAX_ANSWER {
            return Err("invalid");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn bearer(token: &str) -> Result<reqwest::header::HeaderValue, &'static str> {
    let text = Zeroizing::new(format!("Bearer {token}"));
    let mut v = reqwest::header::HeaderValue::from_str(&text).map_err(|_| "invalid")?;
    v.set_sensitive(true);
    Ok(v)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Generated {
    access_token: String,
}

/// A token of the service account `email`, made with `token`. `not_configured` when Google refuses `token` itself, so
/// a bad identity of the gateway's is never blamed on the account.
pub(crate) async fn impersonate(
    http: &reqwest::Client,
    google: &GoogleEndpoints,
    token: &str,
    email: &str,
    lifetime_secs: i64,
) -> Result<Zeroizing<String>, &'static str> {
    let url = format!(
        "{}/v1/projects/-/serviceAccounts/{email}:generateAccessToken",
        google.iam_credentials
    );
    let resp = http
        .post(url)
        .header(reqwest::header::AUTHORIZATION, bearer(token)?)
        .json(&json!({"scope": [SCOPE], "lifetime": format!("{lifetime_secs}s")}))
        .send()
        .await
        .map_err(|_| "transient")?;
    match resp.status().as_u16() {
        200 => {}
        401 => return Err("not_configured"),
        429 => return Err("rate_limited"),
        // No such account, or one that does not let this gateway in.
        400..=499 => return Err("auth"),
        _ => return Err("transient"),
    }
    let body = read(resp).await?;
    let g: Generated = serde_json::from_slice(&body).map_err(|_| "invalid")?;
    Ok(Zeroizing::new(g.access_token))
}

/// Trades the gateway's AWS identity for a Google token: Google replays the signed `GetCallerIdentity` request to AWS
/// (https://cloud.google.com/iam/docs/workload-identity-federation-with-other-clouds). The signature covers the
/// provider it is meant for, so it is good for nothing else.
async fn from_aws(
    http: &reqwest::Client,
    trust: &GcpTrust,
    account: &ExternalAccount,
) -> Result<Zeroizing<String>, &'static str> {
    if account.subject_token_type != AWS_TOKEN_TYPE {
        return Err("not_configured");
    }
    let creds = crate::aws_role::ambient(trust.env.as_ref(), http).await?;
    let region = trust
        .env
        .var("AWS_REGION")
        .or_else(|| trust.env.var("AWS_DEFAULT_REGION"))
        .ok_or("not_configured")?;
    let host = format!("sts.{region}.amazonaws.com");
    let query = "Action=GetCallerIdentity&Version=2011-06-15";
    let target = "x-goog-cloud-target-resource";
    let req = sigv4::Request {
        method: "POST".into(),
        path: "/".into(),
        query: query.into(),
        headers: vec![
            ("host".into(), host.clone()),
            (target.into(), account.audience.clone()),
        ],
        payload_hash: sigv4::hex_sha256(b""),
    };
    let amz_date = sigv4::amz_date(SystemTime::now());
    let scope = sigv4::Scope {
        date: amz_date[..8].to_string(),
        region,
        service: "sts".into(),
    };
    let signed = sigv4::sign(&req, &creds, &scope, &amz_date, &[target.to_owned()]);
    let mut headers = vec![
        json!({"key": "host", "value": host}),
        json!({"key": target, "value": account.audience}),
    ];
    headers.extend(
        signed
            .headers
            .iter()
            .map(|(k, v)| json!({"key": k, "value": v.as_str()})),
    );
    let request = Zeroizing::new(
        json!({
            "url": format!("https://{host}?{query}"),
            "method": "POST",
            "headers": headers,
        })
        .to_string(),
    );
    let subject: Zeroizing<String> =
        Zeroizing::new(url::form_urlencoded::byte_serialize(request.as_bytes()).collect());
    let form = [
        (
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ),
        ("audience", account.audience.as_str()),
        ("scope", SCOPE),
        (
            "requested_token_type",
            "urn:ietf:params:oauth:token-type:access_token",
        ),
        ("subject_token_type", AWS_TOKEN_TYPE),
        ("subject_token", &subject),
    ];
    let federated = token_request(http, &trust.google.sts_url, None, &form, None)
        .await?
        .into_access_token();
    let email = account
        .service_account_impersonation_url
        .rsplit_once("/serviceAccounts/")
        .and_then(|(_, e)| e.strip_suffix(":generateAccessToken"))
        .ok_or("not_configured")?;
    impersonate(http, &trust.google, &federated, email, LIFETIME_SECS).await
}

/// The metadata server's token of the machine this gateway runs on, and how long it still lasts.
async fn from_metadata(
    http: &reqwest::Client,
    google: &GoogleEndpoints,
) -> Result<(Zeroizing<String>, Duration), &'static str> {
    #[derive(Deserialize)]
    struct Answer {
        access_token: String,
        expires_in: u64,
    }
    let resp = http
        .get(format!(
            "{}/computeMetadata/v1/instance/service-accounts/default/token",
            google.metadata
        ))
        .header("Metadata-Flavor", "Google")
        .timeout(Duration::from_secs(3))
        .send()
        .await
        .map_err(|_| "not_configured")?;
    if !resp.status().is_success() {
        return Err("not_configured");
    }
    let body = read(resp).await?;
    let a: Answer = serde_json::from_slice(&body).map_err(|_| "not_configured")?;
    Ok((
        Zeroizing::new(a.access_token),
        Duration::from_secs(a.expires_in),
    ))
}

/// The gateway's own Google access token. `not_configured` when it has no Google identity, or one Google refuses: the
/// operator fixes that, not the owner of the connection.
async fn own_token(
    http: &reqwest::Client,
    trust: &GcpTrust,
    now: i64,
) -> Result<Zeroizing<String>, &'static str> {
    let mut own = trust.own.lock().await;
    if let Some((token, until)) = own.as_ref()
        && tokio::time::Instant::now() < *until
    {
        return Ok(token.clone());
    }
    let file = match trust.env.var(ENV_CREDENTIALS_FILE) {
        Some(path) => Some(trust.env.file(&path).ok_or("not_configured")?),
        None => trust.env.var(ENV_CREDENTIALS),
    }
    .map(Zeroizing::new);
    let made = match &file {
        None => from_metadata(http, &trust.google)
            .await
            .map(|(t, left)| (t, left.saturating_sub(OWN_TOKEN_MARGIN).min(OWN_TOKEN_FOR))),
        Some(text) => match serde_json::from_str::<ExternalAccount>(text) {
            Ok(account) => from_aws(http, trust, &account).await,
            Err(_) => gcp_key::token(http, &trust.google, text, now).await,
        }
        .map(|t| (t, OWN_TOKEN_FOR)),
    };
    let (token, reuse) = made.map_err(|e| match e {
        "auth" | "invalid" => "not_configured",
        e => e,
    })?;
    *own = Some((token.clone(), tokio::time::Instant::now() + reuse));
    Ok(token)
}

/// Signs in as the connection's service account for one run. `org_public_id` is the run's workspace.
pub async fn sign_in(
    trust: &GcpTrust,
    http: &reqwest::Client,
    email: &str,
    org_public_id: &str,
    now: i64,
) -> Result<AuthContext, &'static str> {
    let suffix = ls_providers::gcp::account_suffix(org_public_id);
    if org_public_id.is_empty() || !ls_providers::gcp::is_workspace_account(email, &suffix) {
        return Err("invalid");
    }
    let own = own_token(http, trust, now).await?;
    let token = match impersonate(http, &trust.google, &own, email, LIFETIME_SECS).await {
        Ok(t) => t,
        Err(e) => {
            if e == "not_configured" {
                // Google no longer takes the gateway's token: the next run gets a new one.
                *trust.own.lock().await = None;
            }
            return Err(e);
        }
    };
    Ok(AuthContext::new(METHOD).with("token", token))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    const ORG: &str = "org_7Hq2Lm";
    const OWN: &str = "gateway@locksmith-test.iam.gserviceaccount.com";

    struct FakeEnv(HashMap<&'static str, String>);

    impl Env for FakeEnv {
        fn var(&self, name: &str) -> Option<String> {
            self.0.get(name).cloned()
        }
        fn file(&self, _: &str) -> Option<String> {
            None
        }
    }

    fn trust(google: &MockServer, env: &[(&'static str, String)]) -> GcpTrust {
        let uri = google.uri();
        GcpTrust::new(
            Arc::new(FakeEnv(env.iter().cloned().collect())),
            GoogleEndpoints {
                token_url: format!("{uri}/token"),
                sts_url: format!("{uri}/sts"),
                iam_credentials: uri.clone(),
                metadata: uri,
            },
        )
    }

    fn http() -> reqwest::Client {
        crate::http_client::build(Duration::from_secs(5), Duration::from_secs(10), None).unwrap()
    }

    fn account() -> String {
        format!(
            "locksmith-{}@acme-production.iam.gserviceaccount.com",
            ls_providers::gcp::account_suffix(ORG)
        )
    }

    /// `email`'s token, for a caller that holds `caller`.
    async fn generates(google: &MockServer, email: &str, caller: &str, token: &str) {
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/projects/-/serviceAccounts/{email}:generateAccessToken"
            )))
            .and(header("authorization", format!("Bearer {caller}").as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "accessToken": token, "expireTime": "2030-01-01T00:00:00Z"
            })))
            .mount(google)
            .await;
    }

    async fn metadata(google: &MockServer) {
        metadata_for(google, 3599, 1).await;
    }

    /// The metadata server, whose token has `expires_in` seconds left; asked `times` times.
    async fn metadata_for(google: &MockServer, expires_in: u64, times: u64) {
        Mock::given(method("GET"))
            .and(path(
                "/computeMetadata/v1/instance/service-accounts/default/token",
            ))
            .and(header("metadata-flavor", "Google"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "own-token", "expires_in": expires_in, "token_type": "Bearer"
            })))
            .expect(times)
            .mount(google)
            .await;
    }

    #[tokio::test]
    async fn the_gateway_makes_a_token_for_the_workspace_s_account_and_reuses_its_own() {
        let google = MockServer::start().await;
        metadata(&google).await;
        generates(&google, &account(), "own-token", "customer-token").await;
        let t = trust(&google, &[]);
        for _ in 0..2 {
            let auth = sign_in(&t, &http(), &account(), ORG, 0).await.unwrap();
            assert_eq!(auth.get("token"), Some("customer-token"));
        }
    }

    #[tokio::test]
    async fn another_workspace_s_account_is_refused_before_any_call() {
        let google = MockServer::start().await;
        let t = trust(&google, &[]);
        for org in ["org_other", ""] {
            assert_eq!(
                sign_in(&t, &http(), &account(), org, 0).await.err(),
                Some("invalid")
            );
        }
        assert!(google.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_account_that_does_not_trust_the_gateway_is_auth() {
        let google = MockServer::start().await;
        metadata(&google).await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&google)
            .await;
        assert_eq!(
            sign_in(&trust(&google, &[]), &http(), &account(), ORG, 0)
                .await
                .err(),
            Some("auth")
        );
    }

    #[tokio::test]
    async fn an_own_token_near_its_end_is_not_used_again() {
        let google = MockServer::start().await;
        metadata_for(&google, 30, 2).await;
        generates(&google, &account(), "own-token", "customer-token").await;
        let t = trust(&google, &[]);
        for _ in 0..2 {
            sign_in(&t, &http(), &account(), ORG, 0).await.unwrap();
        }
    }

    /// The connection's health must not turn bad for what only the operator can fix.
    #[tokio::test]
    async fn a_refused_gateway_identity_is_not_the_connection_s_fault_and_is_not_kept() {
        let google = MockServer::start().await;
        metadata_for(&google, 3599, 2).await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&google)
            .await;
        let t = trust(&google, &[]);
        for _ in 0..2 {
            assert_eq!(
                sign_in(&t, &http(), &account(), ORG, 0).await.err(),
                Some("not_configured")
            );
        }

        // Google refuses the exchange of the gateway's AWS identity.
        let google = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/sts"))
            .respond_with(ResponseTemplate::new(400))
            .expect(1)
            .mount(&google)
            .await;
        let config = json!({
            "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/aws",
            "subject_token_type": AWS_TOKEN_TYPE,
            "service_account_impersonation_url": format!("https://x.test/v1/projects/-/serviceAccounts/{OWN}:generateAccessToken"),
        });
        let t = trust(
            &google,
            &[
                (ENV_CREDENTIALS, config.to_string()),
                ("AWS_ACCESS_KEY_ID", "AKIDGATEWAY".into()),
                ("AWS_SECRET_ACCESS_KEY", "gateway-secret".into()),
                ("AWS_REGION", "eu-west-1".into()),
            ],
        );
        assert_eq!(
            sign_in(&t, &http(), &account(), ORG, 0).await.err(),
            Some("not_configured")
        );
    }

    #[tokio::test]
    async fn a_gateway_with_no_google_identity_is_not_configured() {
        let google = MockServer::start().await;
        for env in [vec![], vec![(ENV_CREDENTIALS, "not a file".to_owned())]] {
            assert_eq!(
                sign_in(&trust(&google, &env), &http(), &account(), ORG, 0)
                    .await
                    .err(),
                Some("not_configured")
            );
        }
    }

    #[tokio::test]
    async fn an_aws_identity_is_federated_for_the_named_provider_only() {
        let google = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/sts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "federated", "expires_in": 3599, "token_type": "Bearer"
            })))
            .mount(&google)
            .await;
        generates(&google, OWN, "federated", "own-token").await;
        generates(&google, &account(), "own-token", "customer-token").await;
        let audience = "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/aws";
        let config = json!({
            "type": "external_account",
            "audience": audience,
            "subject_token_type": AWS_TOKEN_TYPE,
            "token_url": "https://elsewhere.test/token",
            "service_account_impersonation_url":
                format!("https://elsewhere.test/v1/projects/-/serviceAccounts/{OWN}:generateAccessToken"),
        });
        let t = trust(
            &google,
            &[
                (ENV_CREDENTIALS, config.to_string()),
                ("AWS_ACCESS_KEY_ID", "AKIDGATEWAY".into()),
                ("AWS_SECRET_ACCESS_KEY", "gateway-secret".into()),
                ("AWS_SESSION_TOKEN", "session".into()),
                ("AWS_REGION", "eu-west-1".into()),
            ],
        );
        let auth = sign_in(&t, &http(), &account(), ORG, 0).await.unwrap();
        assert_eq!(auth.get("token"), Some("customer-token"));

        let sent = &google.received_requests().await.unwrap()[0];
        let form: HashMap<String, String> = url::form_urlencoded::parse(&sent.body)
            .into_owned()
            .collect();
        assert_eq!(form["audience"], audience);
        // The subject token is itself URL encoded.
        let subject = url::form_urlencoded::parse(form["subject_token"].as_bytes())
            .next()
            .unwrap()
            .0
            .into_owned();
        let request: serde_json::Value = serde_json::from_str(&subject).unwrap();
        assert_eq!(
            request["url"],
            "https://sts.eu-west-1.amazonaws.com?Action=GetCallerIdentity&Version=2011-06-15"
        );
        let headers: HashMap<&str, &str> = request["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| (h["key"].as_str().unwrap(), h["value"].as_str().unwrap()))
            .collect();
        assert_eq!(headers["x-goog-cloud-target-resource"], audience);
        assert!(headers["authorization"].contains(
            "SignedHeaders=host;x-amz-date;x-amz-security-token;x-goog-cloud-target-resource"
        ));
        assert!(!subject.contains("gateway-secret"));
    }
}
