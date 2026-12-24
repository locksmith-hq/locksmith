//! Roles in a customer's AWS account, assumed with the gateway's own identity: no key is stored. A cloud role
//! (`aws.rs`, credentials handed to an agent) requires its own public id as the external id; the rest of this page is
//! about the `aws-role` sign-in of a sync to AWS (Secrets Manager, Parameter Store). The customer makes a
//! role in their account that trusts this gateway's own AWS identity, on the condition that the external id is their
//! workspace's public id. For each run the gateway takes its ambient credentials ([`ambient`]), calls STS
//! `AssumeRole` on the connection's role with that external id, and hands the adapter the short-lived credentials.
//!
//! The external id comes from the run's own workspace, never from the connection, so another workspace that learns a
//! role's ARN cannot use it (the confused-deputy guard AWS documents for third-party roles).
//!
//! Ambient credentials, in the order the AWS SDKs read them: `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` /
//! `AWS_SESSION_TOKEN` (a Lambda's execution role, or keys an admin gave a self-hosted gateway), then the container
//! credentials endpoint (`AWS_CONTAINER_CREDENTIALS_FULL_URI` or `_RELATIVE_URI`, with
//! `AWS_CONTAINER_AUTHORIZATION_TOKEN[_FILE]`: an ECS task role or EKS Pod Identity). Errors are fixed slugs; no STS
//! or endpoint text and no credential reaches a log.

use std::time::Duration;

use ls_providers::AuthContext;
use ls_proxy::aws::Credentials;
use serde::Deserialize;
use zeroize::Zeroizing;

/// The ECS container credentials host (`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` is a path on it).
const ECS_HOST: &str = "http://169.254.170.2";
/// The shortest session STS gives: a run takes under a minute.
pub const SESSION_SECS: u32 = 900;
/// The session name the customer sees in CloudTrail.
pub const SESSION_NAME: &str = "locksmith-sync";
/// The session name of a test of a cloud role, before anything uses it.
pub const TEST_SESSION_NAME: &str = "locksmith-test";
/// The session policy of a test: it proves the sign-in, and its credentials can do nothing.
pub const DENY_ALL: &str =
    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}"#;

/// How the gateway assumes a customer's role.
#[derive(Clone)]
pub struct AwsTrust {
    /// Where the STS calls go. `None`: the regional AWS endpoint.
    pub sts_endpoint: Option<String>,
    /// Where the gateway's own credentials are read from: the process environment outside tests.
    pub env: std::sync::Arc<dyn Env>,
    /// The gateway's own AWS account, read once: a role there is never assumed for a customer.
    pub own_account: std::sync::Arc<tokio::sync::OnceCell<String>>,
}

impl Default for AwsTrust {
    fn default() -> Self {
        Self {
            sts_endpoint: None,
            env: std::sync::Arc::new(ProcessEnv),
            own_account: Default::default(),
        }
    }
}

/// An STS failure as a run's error slug: an unreachable, slow or busy STS is `transient`; anything else (an untrusted
/// role, a wrong external id, a missing role) refuses the sign-in. Only the parts `ls_proxy`'s STS client writes itself
/// are read (`<Action>: request failed: …`, `<Action>: could not read the response (HTTP n)`, `<Action> failed: HTTP
/// <status> <code>: …`), never STS's message, which names the customer's role. STS's text is dropped here, never logged.
fn sts_failure(e: &str) -> &'static str {
    // The client writes `<Action>: ...` or `<Action> failed: HTTP ...`, and the action is one word.
    // Read only what follows it, so text STS echoes back (a role name, say) is never matched.
    let rest = &e[e.find([':', ' ']).unwrap_or(e.len())..];
    if rest.starts_with(": request failed: ")
        || rest.starts_with(": could not read the response (HTTP ")
    {
        return "transient";
    }
    let Some(rest) = rest.strip_prefix(" failed: HTTP ") else {
        return "auth";
    };
    let (status, code) = match rest.split_once(' ') {
        Some((status, rest)) => (status, rest.split(':').next().unwrap_or("")),
        None => (rest, ""),
    };
    if status.starts_with('5')
        || matches!(
            code,
            "Throttling" | "ThrottlingException" | "RequestLimitExceeded"
        )
    {
        "transient"
    } else {
        "auth"
    }
}

/// How the process environment is read (tests pass their own).
pub trait Env: Send + Sync {
    fn var(&self, name: &str) -> Option<String>;
    fn file(&self, path: &str) -> Option<String>;
}

/// The real process environment.
pub struct ProcessEnv;

impl Env for ProcessEnv {
    fn var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|v| !v.trim().is_empty())
    }
    fn file(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ContainerCredentials {
    access_key_id: String,
    secret_access_key: String,
    token: Option<String>,
}

/// The gateway's own AWS credentials. `not_configured` when it has none.
pub async fn ambient(env: &dyn Env, http: &reqwest::Client) -> Result<Credentials, &'static str> {
    if let (Some(id), Some(secret)) = (
        env.var("AWS_ACCESS_KEY_ID"),
        env.var("AWS_SECRET_ACCESS_KEY"),
    ) {
        return Ok(Credentials {
            access_key_id: id,
            secret_access_key: Zeroizing::new(secret),
            session_token: env.var("AWS_SESSION_TOKEN").map(Zeroizing::new),
        });
    }
    let url = match (
        env.var("AWS_CONTAINER_CREDENTIALS_FULL_URI"),
        env.var("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"),
    ) {
        (Some(full), _) => full,
        (None, Some(rel)) if rel.starts_with('/') => format!("{ECS_HOST}{rel}"),
        _ => return Err("not_configured"),
    };
    let url = url::Url::parse(&url).map_err(|_| "not_configured")?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("not_configured");
    }
    let token = env
        .var("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")
        .and_then(|p| env.file(&p))
        .or_else(|| env.var("AWS_CONTAINER_AUTHORIZATION_TOKEN"))
        // Wrapped as read (moved, not copied), so the untrimmed value is wiped too.
        .map(Zeroizing::new)
        .map(|t| Zeroizing::new(t.trim().to_owned()));
    let mut rb = http.get(url).timeout(Duration::from_secs(5));
    if let Some(t) = &token {
        let mut v = reqwest::header::HeaderValue::from_str(t).map_err(|_| "not_configured")?;
        v.set_sensitive(true);
        rb = rb.header(reqwest::header::AUTHORIZATION, v);
    }
    let resp = rb.send().await.map_err(|_| "transient")?;
    if !resp.status().is_success() {
        return Err("not_configured");
    }
    let body = Zeroizing::new(resp.bytes().await.map_err(|_| "transient")?.to_vec());
    let c: ContainerCredentials = serde_json::from_slice(&body).map_err(|_| "not_configured")?;
    // Moved, not copied, into types that wipe them.
    Ok(Credentials {
        access_key_id: c.access_key_id,
        secret_access_key: Zeroizing::new(c.secret_access_key),
        session_token: c.token.map(Zeroizing::new),
    })
}

/// An IAM role ARN: `arn:<partition>:iam::<12 digits>:role/<path and name>`.
pub fn valid_role_arn(arn: &str) -> bool {
    let Some(rest) = arn.strip_prefix("arn:") else {
        return false;
    };
    let mut parts = rest.splitn(5, ':');
    let (Some(partition), Some("iam"), Some(""), Some(account), Some(resource)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    matches!(partition, "aws" | "aws-cn" | "aws-us-gov")
        && account.len() == 12
        && account.bytes().all(|b| b.is_ascii_digit())
        && resource.strip_prefix("role/").is_some_and(|n| {
            !n.is_empty()
                && n.len() <= 512
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-/".contains(&b))
        })
}

/// The account of a role ARN [`valid_role_arn`] accepted.
fn role_account(arn: &str) -> Option<&str> {
    arn.split(':').nth(4)
}

/// One role to assume with the gateway's own identity.
pub struct Assume {
    pub role_arn: String,
    pub region: String,
    /// What the role's trust must require. Always the control plane's, never typed in by anyone.
    pub external_id: String,
    pub session_name: String,
    /// Narrows what the credentials may do, below what the role allows.
    pub policy: Option<String>,
    pub duration_secs: u32,
}

/// Assumes a customer's role with the gateway's own identity and answers the short-lived credentials and when they end
/// (Unix seconds), or a fixed reason: `not_configured`, `invalid`, `auth` or `transient`.
pub async fn assume_role(
    trust: &AwsTrust,
    http: &reqwest::Client,
    call: Assume,
) -> Result<(Credentials, i64), &'static str> {
    if !valid_role_arn(&call.role_arn) {
        return Err("invalid");
    }
    let base = ambient(trust.env.as_ref(), http).await?;
    // A role in the gateway's own account is Locksmith's, not a customer's: one that trusts the gateway without an
    // external id condition would otherwise be assumed for any workspace that names it. The account is read once.
    let known = trust.own_account.get().cloned();
    if known
        .as_deref()
        .is_some_and(|own| role_account(&call.role_arn) == Some(own))
    {
        return Err("invalid");
    }
    let endpoint = trust.sts_endpoint.clone();
    let (own, assumed) = tokio::task::spawn_blocking(move || {
        let endpoint = endpoint.as_deref();
        let own = match known {
            Some(own) => own,
            None => match ls_proxy::aws::sts::caller_account(&base, &call.region, endpoint) {
                Ok(own) => own,
                Err(e) => return (None, Err(sts_failure(&e))),
            },
        };
        if role_account(&call.role_arn) == Some(own.as_str()) {
            return (Some(own), Err("invalid"));
        }
        // STS refuses an untrusted role, a wrong external id or a missing role alike: the sign-in is refused.
        let assumed = ls_proxy::aws::sts::assume_role(
            &base,
            &call.region,
            &call.role_arn,
            Some(&call.external_id),
            &call.session_name,
            call.policy.as_deref(),
            call.duration_secs,
            endpoint,
        )
        .map_err(|e| sts_failure(&e))
        // The gateway's own credentials never go on, whatever answered.
        .and_then(|(creds, expiry)| {
            let own_key = creds.access_key_id == base.access_key_id
                || *creds.secret_access_key == *base.secret_access_key;
            if own_key {
                Err("auth")
            } else {
                Ok((creds, expiry))
            }
        });
        (Some(own), assumed)
    })
    .await
    .map_err(|_| "transient")?;
    if let Some(own) = own {
        let _ = trust.own_account.set(own);
    }
    assumed
}

/// Assumes the connection's role for one run and answers the adapter's sign-in: the short-lived credentials under the
/// `aws-role` method. `external_id` is the run's workspace public id.
pub async fn sign_in(
    trust: &AwsTrust,
    http: &reqwest::Client,
    role_arn: &str,
    region: &str,
    external_id: &str,
) -> Result<AuthContext, &'static str> {
    let creds = assume(trust, http, role_arn, region, external_id, SESSION_NAME).await?;
    Ok(AuthContext::new("aws-role")
        .with("access_key_id", Zeroizing::new(creds.access_key_id.clone()))
        .with("secret_access_key", creds.secret_access_key)
        .with("session_token", creds.session_token.ok_or("auth")?))
}

/// Assumes a customer's role and answers its short-lived credentials. `external_id` is the workspace's public id, taken
/// from the workspace the call is for and never from what the customer typed; `session_name` is what the customer sees
/// in CloudTrail. An error is a run's slug: `invalid`, `not_configured`, `transient` or `auth`.
pub async fn assume(
    trust: &AwsTrust,
    http: &reqwest::Client,
    role_arn: &str,
    region: &str,
    external_id: &str,
    session_name: &'static str,
) -> Result<Credentials, &'static str> {
    let role = Assume {
        role_arn: role_arn.to_owned(),
        region: region.to_owned(),
        external_id: external_id.to_owned(),
        session_name: session_name.to_owned(),
        policy: None,
        duration_secs: SESSION_SECS,
    };
    let (creds, _expiry) = assume_role(trust, http, role).await?;
    Ok(creds)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use wiremock::matchers::{body_string_contains, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    #[derive(Default)]
    struct FakeEnv(HashMap<String, String>);

    impl Env for FakeEnv {
        fn var(&self, name: &str) -> Option<String> {
            self.0.get(name).cloned()
        }
        fn file(&self, path: &str) -> Option<String> {
            self.0.get(&format!("file:{path}")).cloned()
        }
    }

    fn env(pairs: &[(&str, &str)]) -> FakeEnv {
        FakeEnv(
            pairs
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect(),
        )
    }

    fn http() -> reqwest::Client {
        crate::http_client::build(Duration::from_secs(5), Duration::from_secs(10), None).unwrap()
    }

    fn trust(sts: &MockServer, e: FakeEnv) -> AwsTrust {
        AwsTrust {
            sts_endpoint: Some(format!("{}/", sts.uri())),
            env: std::sync::Arc::new(e),
            own_account: Default::default(),
        }
    }

    /// STS answers `GetCallerIdentity` with the gateway's own account, 111122223333.
    async fn identity(sts: &MockServer) {
        Mock::given(method("POST"))
            .and(body_string_contains("Action=GetCallerIdentity"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<GetCallerIdentityResponse><GetCallerIdentityResult>\
                 <Arn>arn:aws:sts::111122223333:assumed-role/gw/x</Arn><UserId>AROA:x</UserId>\
                 <Account>111122223333</Account></GetCallerIdentityResult></GetCallerIdentityResponse>",
            ))
            .mount(sts)
            .await;
    }

    const ROLE: &str = "arn:aws:iam::123456789012:role/locksmith-sync";

    fn sts_ok() -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_string(
            "<AssumeRoleResponse><AssumeRoleResult><Credentials>\
             <AccessKeyId>ASIATEMP</AccessKeyId><SecretAccessKey>temp-secret</SecretAccessKey>\
             <SessionToken>temp-token</SessionToken><Expiration>2030-01-01T00:00:00Z</Expiration>\
             </Credentials></AssumeRoleResult></AssumeRoleResponse>",
        )
    }

    #[test]
    fn sts_failures_read_only_the_status_and_code() {
        assert_eq!(
            sts_failure("AssumeRole: request failed: io: connection refused"),
            "transient"
        );
        assert_eq!(
            sts_failure("AssumeRole: could not read the response (HTTP 200)"),
            "transient"
        );
        assert_eq!(sts_failure("AssumeRole failed: HTTP 503"), "transient");
        assert_eq!(
            sts_failure("AssumeRole failed: HTTP 400 Throttling: Rate exceeded"),
            "transient"
        );
        assert_eq!(
            sts_failure("AssumeRole failed: HTTP 403 AccessDenied: no"),
            "auth"
        );
        // The message names the customer's role: a role called ThrottlingSync is still a refusal.
        assert_eq!(
            sts_failure(
                "AssumeRole failed: HTTP 403 AccessDenied: User arn:aws:sts::123456789012:assumed-role/gw/s is not \
                 authorized to perform: sts:AssumeRole on resource: arn:aws:iam::123456789012:role/ThrottlingSync: request failed: x"
            ),
            "auth"
        );
        assert_eq!(
            sts_failure("AssumeRole: response has no Credentials"),
            "auth"
        );
    }

    #[test]
    fn role_arns() {
        assert!(valid_role_arn(ROLE));
        assert!(valid_role_arn(
            "arn:aws-cn:iam::123456789012:role/path/to/name+x=y,z.@_-"
        ));
        assert!(!valid_role_arn("arn:aws:iam::123456789012:user/x"));
        assert!(!valid_role_arn("arn:aws:iam::12345:role/x"));
        assert!(!valid_role_arn("arn:aws:s3:::bucket"));
        assert!(!valid_role_arn("arn:aws:iam::123456789012:role/"));
        assert!(!valid_role_arn("arn:aws:iam::123456789012:role/a b"));
    }

    #[tokio::test]
    async fn assumes_the_role_with_the_workspace_as_external_id() {
        let sts = MockServer::start().await;
        identity(&sts).await;
        Mock::given(method("POST"))
            .and(path("/"))
            .and(body_string_contains("Action=AssumeRole"))
            .respond_with(sts_ok())
            .expect(1)
            .mount(&sts)
            .await;
        let e = env(&[
            ("AWS_ACCESS_KEY_ID", "AKIDGATEWAY"),
            ("AWS_SECRET_ACCESS_KEY", "gw-secret"),
        ]);
        let auth = sign_in(&trust(&sts, e), &http(), ROLE, "eu-west-1", "org_abc123")
            .await
            .unwrap();
        assert_eq!(auth.method, "aws-role");
        assert_eq!(auth.get("access_key_id"), Some("ASIATEMP"));
        assert_eq!(auth.get("secret_access_key"), Some("temp-secret"));
        assert_eq!(auth.get("session_token"), Some("temp-token"));
        let reqs = sts.received_requests().await.unwrap();
        // GetCallerIdentity first (the gateway's own account), then the assume.
        assert_eq!(reqs.len(), 2);
        let reqs = &reqs[1..];
        let form: HashMap<String, String> = url::form_urlencoded::parse(&reqs[0].body)
            .into_owned()
            .collect();
        assert_eq!(form["Action"], "AssumeRole");
        assert_eq!(form["RoleArn"], ROLE);
        assert_eq!(form["ExternalId"], "org_abc123");
        assert_eq!(form["DurationSeconds"], "900");
        let auth_header = reqs[0]
            .headers
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(auth_header.contains("Credential=AKIDGATEWAY/"));
        assert!(auth_header.contains("/eu-west-1/sts/aws4_request"));
    }

    #[tokio::test]
    async fn a_refused_assume_is_an_auth_failure_and_no_credentials_is_not_configured() {
        let sts = MockServer::start().await;
        identity(&sts).await;
        Mock::given(method("POST"))
            .and(body_string_contains("Action=AssumeRole"))
            .respond_with(ResponseTemplate::new(403).set_body_string(
                "<ErrorResponse><Error><Code>AccessDenied</Code><Message>not trusted</Message></Error></ErrorResponse>",
            ))
            .mount(&sts)
            .await;
        let keys = || {
            env(&[
                ("AWS_ACCESS_KEY_ID", "AKID"),
                ("AWS_SECRET_ACCESS_KEY", "s"),
            ])
        };
        let err = sign_in(&trust(&sts, keys()), &http(), ROLE, "us-east-1", "org_x").await;
        assert_eq!(err.err(), Some("auth"));
        let err = sign_in(&trust(&sts, env(&[])), &http(), ROLE, "us-east-1", "org_x").await;
        assert_eq!(err.err(), Some("not_configured"));
        let err = sign_in(
            &trust(&sts, keys()),
            &http(),
            "arn:aws:iam::1:role/x",
            "us-east-1",
            "org_x",
        )
        .await;
        assert_eq!(err.err(), Some("invalid"));
    }

    #[tokio::test]
    async fn a_role_in_the_gateway_s_own_account_is_never_assumed() {
        let sts = MockServer::start().await;
        identity(&sts).await;
        Mock::given(method("POST"))
            .and(body_string_contains("Action=AssumeRole"))
            .respond_with(sts_ok())
            .expect(0)
            .mount(&sts)
            .await;
        let t = trust(
            &sts,
            env(&[
                ("AWS_ACCESS_KEY_ID", "AKID"),
                ("AWS_SECRET_ACCESS_KEY", "s"),
            ]),
        );
        let own = "arn:aws:iam::111122223333:role/locksmith-internal";
        assert_eq!(
            sign_in(&t, &http(), own, "us-east-1", "org_x").await.err(),
            Some("invalid")
        );
        // Read once: the second refusal needs no STS call.
        assert_eq!(
            sign_in(&t, &http(), own, "us-east-1", "org_x").await.err(),
            Some("invalid")
        );
        let calls = sts.received_requests().await.unwrap().len();
        assert_eq!(calls, 1, "one GetCallerIdentity, no AssumeRole");
    }

    #[tokio::test]
    async fn an_unreachable_or_busy_sts_is_transient_not_a_refusal() {
        let t = AwsTrust {
            sts_endpoint: Some("http://127.0.0.1:9/".into()),
            env: std::sync::Arc::new(env(&[
                ("AWS_ACCESS_KEY_ID", "AKID"),
                ("AWS_SECRET_ACCESS_KEY", "s"),
            ])),
            own_account: Default::default(),
        };
        assert_eq!(
            sign_in(&t, &http(), ROLE, "us-east-1", "org_x").await.err(),
            Some("transient")
        );
        let sts = MockServer::start().await;
        identity(&sts).await;
        Mock::given(method("POST"))
            .and(body_string_contains("Action=AssumeRole"))
            .respond_with(ResponseTemplate::new(503).set_body_string("unavailable"))
            .mount(&sts)
            .await;
        let t = trust(
            &sts,
            env(&[
                ("AWS_ACCESS_KEY_ID", "AKID"),
                ("AWS_SECRET_ACCESS_KEY", "s"),
            ]),
        );
        assert_eq!(
            sign_in(&t, &http(), ROLE, "us-east-1", "org_x").await.err(),
            Some("transient")
        );
    }

    #[tokio::test]
    async fn reads_the_container_credentials_endpoint_with_its_token() {
        let ecs = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/credentials/abc"))
            .and(header("authorization", "pod-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "AccessKeyId": "ASIATASK",
                "SecretAccessKey": "task-secret",
                "Token": "task-token",
                "Expiration": "2030-01-01T00:00:00Z",
            })))
            .expect(1)
            .mount(&ecs)
            .await;
        let e = env(&[
            (
                "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                &format!("{}/v2/credentials/abc", ecs.uri()),
            ),
            ("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", "/var/run/token"),
            ("file:/var/run/token", "pod-token\n"),
        ]);
        let c = ambient(&e, &http()).await.unwrap();
        assert_eq!(c.access_key_id, "ASIATASK");
        assert_eq!(c.secret_access_key.as_str(), "task-secret");
        assert_eq!(
            c.session_token.as_deref().map(|s| s.as_str()),
            Some("task-token")
        );
    }
}
