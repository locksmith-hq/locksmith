//! AWS Secrets Manager (https://docs.aws.amazon.com/secretsmanager/latest/apireference/) and Systems Manager
//! Parameter Store (https://docs.aws.amazon.com/systems-manager/latest/APIReference/), AWS JSON 1.1: every call is a
//! `POST /` with `Content-Type: application/x-amz-json-1.1`, `X-Amz-Target: secretsmanager.<Op>` or
//! `AmazonSSM.<Op>`, and a Signature Version 4 `Authorization` over the signed headers and the body. An error answers
//! 400 with `{"__type": "<Code>", "message": ...}`.
//!
//! Secrets Manager: `ListSecrets` (`Filters` `[{Key: "name", Values}]` matches a name prefix, `MaxResults` 1..100,
//! `NextToken`) answers `SecretList[].Name`; `GetSecretValue` (`SecretId`) answers `SecretString`; `CreateSecret`
//! (`Name`, `SecretString`, `ClientRequestToken` 32..64 characters) fails with `ResourceExistsException`, or
//! `InvalidRequestException` while a secret of that name is scheduled for deletion; `PutSecretValue` (`SecretId`,
//! `SecretString`, `ClientRequestToken`) fails with `InvalidRequestException` on a secret scheduled for deletion;
//! `RestoreSecret` (`SecretId`) cancels the deletion; `DeleteSecret` (`SecretId`, `RecoveryWindowInDays` 7..30)
//! schedules it, and a secret scheduled for deletion is left out of `ListSecrets` and refused by `GetSecretValue` with
//! `InvalidRequestException`. A missing secret is `ResourceNotFoundException`.
//!
//! Parameter Store: `GetParametersByPath` (`Path`, `Recursive`, `WithDecryption`, `MaxResults` 1..10, `NextToken`)
//! answers `Parameters[].Name`/`Value` directly under the path unless recursive; `GetParameters` (`Names` 1..10,
//! `WithDecryption`) answers `Parameters` and `InvalidParameters`; `PutParameter` (`Name`, `Value`, `Type`,
//! `Overwrite`) fails with `ParameterAlreadyExists` without `Overwrite`; `DeleteParameters` (`Names` 1..10) answers
//! `DeletedParameters` and `InvalidParameters`. More than ten names is `ValidationException`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use ls_providers::aws::{Credentials, authorization};
use ls_providers::testing::conformance;
use ls_providers::{
    AuthContext, AwsProvider, Item, Provider, ProviderError, RemoteKey, Scope, SecretBytes,
    registry, runtime,
};
use serde_json::{Value, json};
use wiremock::{MockServer, Request, Respond, ResponseTemplate};
use zeroize::Zeroizing;

use super::*;

const KEY_ID: &str = "AKIDEXAMPLE";
const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const REGION: &str = "eu-west-1";

#[derive(Clone, Default)]
pub struct Aws {
    pub secrets: Arc<Mutex<BTreeMap<String, String>>>,
    /// Secrets scheduled for deletion.
    pub deleted: Arc<Mutex<BTreeSet<String>>>,
    pub params: Arc<Mutex<BTreeMap<String, String>>>,
    /// Secrets whose deletion AWS refuses while they are active (a primary secret with replicas).
    pub replicated: Arc<Mutex<BTreeSet<String>>>,
    /// Operations throttled the next time they are called.
    pub throttled: Arc<Mutex<BTreeSet<String>>>,
    /// The key's policy does not cover listing every parameter.
    pub describe_denied: Arc<Mutex<bool>>,
    /// Operations called, in order.
    pub calls: Arc<Mutex<Vec<String>>>,
    /// The session token a request must carry and sign, when set.
    pub session_token: Option<String>,
}

fn error(code: &str) -> ResponseTemplate {
    ResponseTemplate::new(400).set_body_json(json!({"__type": code, "message": "refused"}))
}

fn ok(v: Value) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("content-type", "application/x-amz-json-1.1")
        .set_body_json(v)
}

/// Whether the request is signed with the test key: recomputes the signature over the headers it says it signed.
fn signed(req: &Request, session_token: Option<&str>) -> Option<(String, String)> {
    let auth = header(req, "authorization")?;
    let rest = auth.strip_prefix("AWS4-HMAC-SHA256 Credential=")?;
    let (cred, rest) = rest.split_once(", SignedHeaders=")?;
    let (names, _) = rest.split_once(", Signature=")?;
    let mut parts = cred.split('/');
    let (id, _date, region, service) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if id != KEY_ID {
        return None;
    }
    // AWS refuses a signature that leaves out the host, the date or the operation.
    let listed: Vec<&str> = names.split(';').collect();
    if !["content-type", "host", "x-amz-date", "x-amz-target"]
        .iter()
        .all(|h| listed.contains(h))
    {
        return None;
    }
    let mut values: Vec<(String, String)> = Vec::new();
    for n in names.split(';') {
        values.push((n.to_owned(), header(req, n)?.to_owned()));
    }
    let token = header(req, "x-amz-security-token");
    if token != session_token || (token.is_some() && !names.contains("x-amz-security-token")) {
        return None;
    }
    let mut headers: Vec<(&str, &str)> = values
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let date = header(req, "x-amz-date")?;
    let creds = Credentials {
        access_key_id: Zeroizing::new(KEY_ID.into()),
        secret_access_key: Zeroizing::new(SECRET.into()),
        session_token: None,
    };
    let expect = authorization(&creds, region, service, date, &mut headers, &req.body);
    (expect == auth).then(|| (region.to_owned(), service.to_owned()))
}

fn names(b: &Value) -> Option<Vec<String>> {
    let n: Vec<String> = b
        .get("Names")?
        .as_array()?
        .iter()
        .map(|x| x.as_str().map(str::to_owned))
        .collect::<Option<_>>()?;
    (!n.is_empty() && n.len() <= 10).then_some(n)
}

fn token_ok(b: &Value) -> bool {
    text(b, "ClientRequestToken").is_some_and(|t| (32..=64).contains(&t.len()))
}

impl Aws {
    fn secrets_manager(&self, op: &str, b: &Value) -> ResponseTemplate {
        let mut s = self.secrets.lock().unwrap();
        let mut deleted = self.deleted.lock().unwrap();
        let id = text(b, "SecretId").or(text(b, "Name")).map(str::to_owned);
        if self.throttled.lock().unwrap().remove(op) {
            return error("ThrottlingException");
        }
        match op {
            "ListSecrets" => {
                let max = b.get("MaxResults").and_then(Value::as_u64).unwrap_or(100) as usize;
                if !(1..=100).contains(&max) {
                    return error("InvalidParameterException");
                }
                let prefix = b
                    .pointer("/Filters/0/Values/0")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let from: usize = text(b, "NextToken")
                    .and_then(|t| t.parse().ok())
                    .unwrap_or(0);
                let all: Vec<&String> = s
                    .keys()
                    .filter(|n| n.starts_with(prefix) && !deleted.contains(*n))
                    .collect();
                let page: Vec<Value> = all
                    .iter()
                    .skip(from)
                    .take(max)
                    .map(|n| json!({"Name": n}))
                    .collect();
                let mut out = json!({"SecretList": page});
                if from + max < all.len() {
                    out["NextToken"] = Value::from((from + max).to_string());
                }
                ok(out)
            }
            "GetSecretValue" => {
                let id = id.unwrap_or_default();
                if deleted.contains(&id) {
                    return error("InvalidRequestException");
                }
                match s.get(&id) {
                    Some(v) => ok(json!({"Name": id, "SecretString": v})),
                    None => error("ResourceNotFoundException"),
                }
            }
            "CreateSecret" => {
                let (Some(id), Some(v), true) = (id, text(b, "SecretString"), token_ok(b)) else {
                    return error("InvalidParameterException");
                };
                if deleted.contains(&id) {
                    return error("InvalidRequestException");
                }
                if s.contains_key(&id) {
                    return error("ResourceExistsException");
                }
                s.insert(id.clone(), v.to_owned());
                ok(json!({"Name": id}))
            }
            "PutSecretValue" => {
                let (Some(id), Some(v), true) = (id, text(b, "SecretString"), token_ok(b)) else {
                    return error("InvalidParameterException");
                };
                if deleted.contains(&id) {
                    return error("InvalidRequestException");
                }
                match s.get_mut(&id) {
                    Some(old) => {
                        *old = v.to_owned();
                        ok(json!({"Name": id}))
                    }
                    None => error("ResourceNotFoundException"),
                }
            }
            "DescribeSecret" => {
                let id = id.unwrap_or_default();
                if !s.contains_key(&id) {
                    return error("ResourceNotFoundException");
                }
                let mut out = json!({"Name": id});
                if deleted.contains(&id) {
                    out["DeletedDate"] = json!(1_797_760_000.0);
                }
                ok(out)
            }
            "RestoreSecret" => {
                let id = id.unwrap_or_default();
                if !s.contains_key(&id) {
                    return error("ResourceNotFoundException");
                }
                deleted.remove(&id);
                ok(json!({"Name": id}))
            }
            "DeleteSecret" => {
                let id = id.unwrap_or_default();
                let days = b.get("RecoveryWindowInDays").and_then(Value::as_u64);
                if !days.is_some_and(|d| (7..=30).contains(&d)) {
                    return error("InvalidParameterException");
                }
                if !s.contains_key(&id) {
                    return error("ResourceNotFoundException");
                }
                if self.replicated.lock().unwrap().contains(&id) && !deleted.contains(&id) {
                    return error("InvalidRequestException");
                }
                if !deleted.insert(id.clone()) {
                    return error("InvalidRequestException");
                }
                ok(json!({"Name": id}))
            }
            _ => error("UnknownOperationException"),
        }
    }

    fn parameter_store(&self, op: &str, b: &Value) -> ResponseTemplate {
        let mut p = self.params.lock().unwrap();
        match op {
            "DescribeParameters" if *self.describe_denied.lock().unwrap() => {
                error("AccessDeniedException")
            }
            "DescribeParameters" => ok(json!({"Parameters": []})),
            "GetParametersByPath" => {
                let max = b.get("MaxResults").and_then(Value::as_u64).unwrap_or(10) as usize;
                let Some(path) = text(b, "Path").filter(|p| p.starts_with('/')) else {
                    return error("ValidationException");
                };
                if !(1..=10).contains(&max) {
                    return error("ValidationException");
                }
                let recursive = b.get("Recursive").and_then(Value::as_bool).unwrap_or(false);
                let decrypt = b
                    .get("WithDecryption")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let base = path.trim_end_matches('/');
                let from: usize = text(b, "NextToken")
                    .and_then(|t| t.parse().ok())
                    .unwrap_or(0);
                let all: Vec<(&String, &String)> = p
                    .iter()
                    .filter(|(n, _)| {
                        n.strip_prefix(base)
                            .and_then(|r| r.strip_prefix('/'))
                            .is_some_and(|r| recursive || !r.contains('/'))
                    })
                    .collect();
                let page: Vec<Value> = all
                    .iter()
                    .skip(from)
                    .take(max)
                    .map(|(n, v)| {
                        let v = if decrypt {
                            (*v).clone()
                        } else {
                            "AQICAH-ciphertext".into()
                        };
                        json!({"Name": n, "Value": v, "Type": "SecureString"})
                    })
                    .collect();
                let mut out = json!({"Parameters": page});
                if from + max < all.len() {
                    out["NextToken"] = Value::from((from + max).to_string());
                }
                ok(out)
            }
            "GetParameters" => {
                let Some(ns) = names(b) else {
                    return error("ValidationException");
                };
                let (found, missing): (Vec<_>, Vec<_>) =
                    ns.iter().partition(|n| p.contains_key(*n));
                ok(json!({
                    "Parameters": found.iter().map(|n| json!({"Name": n, "Value": p[*n], "Type": "SecureString"})).collect::<Vec<_>>(),
                    "InvalidParameters": missing,
                }))
            }
            "PutParameter" => {
                let (Some(n), Some(v)) = (text(b, "Name"), text(b, "Value")) else {
                    return error("ValidationException");
                };
                if text(b, "Type") != Some("SecureString") || v.is_empty() {
                    return error("ValidationException");
                }
                let overwrite = b.get("Overwrite").and_then(Value::as_bool).unwrap_or(false);
                if p.contains_key(n) && !overwrite {
                    return error("ParameterAlreadyExists");
                }
                p.insert(n.to_owned(), v.to_owned());
                ok(json!({"Version": 1, "Tier": "Standard"}))
            }
            "DeleteParameters" => {
                let Some(ns) = names(b) else {
                    return error("ValidationException");
                };
                let (gone, missing): (Vec<_>, Vec<_>) =
                    ns.iter().partition(|n| p.remove(*n).is_some());
                ok(json!({"DeletedParameters": gone, "InvalidParameters": missing}))
            }
            _ => error("UnknownOperationException"),
        }
    }
}

impl Respond for Aws {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        if req.method.as_str() != "POST" || req.url.path() != "/" {
            return ResponseTemplate::new(404);
        }
        if header(req, "content-type") != Some("application/x-amz-json-1.1") {
            return error("SerializationException");
        }
        let Some((region, service)) = signed(req, self.session_token.as_deref()) else {
            return error("InvalidSignatureException");
        };
        let Some(b) = json_body(req) else {
            return error("SerializationException");
        };
        let target = header(req, "x-amz-target").unwrap_or_default();
        self.calls.lock().unwrap().push(target.to_owned());
        assert_eq!(region, REGION, "signed for the connection's region");
        match (service.as_str(), target.split_once('.')) {
            ("secretsmanager", Some(("secretsmanager", op))) => self.secrets_manager(op, &b),
            ("ssm", Some(("AmazonSSM", op))) => self.parameter_store(op, &b),
            _ => error("UnknownOperationException"),
        }
    }
}

/// The built-in manifest with the fake's host allowed: the only change is `config:endpoint` in its egress (a real
/// connection's endpoint must be an AWS host).
fn at_fake(id: &str) -> Arc<ls_providers::manifest::Manifest> {
    let src = registry::BUILTIN.iter().find(|(i, _)| *i == id).unwrap().1;
    let fake = src.replace(
        r#"egress = ["*.amazonaws.com", "*.amazonaws.com.cn"]"#,
        r#"egress = ["*.amazonaws.com", "*.amazonaws.com.cn", "config:endpoint"]"#,
    );
    assert_ne!(fake, src, "{id}: egress line found");
    Arc::new(ls_providers::manifest::Manifest::parse(&fake).unwrap())
}

fn aws(id: &str, secret: &str, session_token: Option<&str>) -> AwsProvider {
    let mut auth = AuthContext::new("api-key")
        .with("access_key_id", Zeroizing::new(KEY_ID.into()))
        .with("secret_access_key", Zeroizing::new(secret.into()));
    if let Some(t) = session_token {
        auth = auth.with("session_token", Zeroizing::new(t.into()));
    }
    AwsProvider::new(
        at_fake(id),
        ls_http::builder().unwrap().build().unwrap(),
        auth,
    )
    .unwrap()
    .allow_http_for_tests()
}

fn sm_scope(server: &MockServer, prefix: &str) -> Scope {
    Scope::new()
        .field("prefix", prefix)
        .config("region", REGION)
        .config("endpoint", &server.uri())
}

fn ssm_scope(server: &MockServer, path: &str) -> Scope {
    Scope::new()
        .field("path", path)
        .config("region", REGION)
        .config("endpoint", &server.uri())
}

fn item(name: &str, value: &str) -> Item {
    Item::new(
        RemoteKey::named(name),
        SecretBytes::new(value.as_bytes().to_vec()),
    )
}

#[tokio::test]
async fn secrets_manager_passes_conformance() {
    let fake = Aws::default();
    let server = serve(fake.clone()).await;
    let p = aws("aws-secrets-manager", SECRET, None);
    let s = sm_scope(&server, "acme/production/");
    p.check(&s).await.unwrap();
    conformance(&p, &s).await;
    // The key was deleted with a recovery window, so it can still be restored.
    assert!(
        fake.deleted
            .lock()
            .unwrap()
            .contains("acme/production/LS_CONFORMANCE_KEY")
    );
}

#[tokio::test]
async fn parameter_store_passes_conformance() {
    let fake = Aws::default();
    let server = serve(fake.clone()).await;
    let p = aws("aws-parameter-store", SECRET, None);
    let s = ssm_scope(&server, "/acme/production");
    p.check(&s).await.unwrap();
    conformance(&p, &s).await;
}

#[tokio::test]
async fn secrets_manager_keeps_to_its_prefix() {
    let fake = Aws::default();
    fake.secrets.lock().unwrap().extend([
        ("acme/production/API_KEY".to_owned(), "one".to_owned()),
        (
            "acme/production-old/API_KEY".to_owned(),
            "theirs".to_owned(),
        ),
        ("other".to_owned(), "theirs".to_owned()),
    ]);
    let server = serve(fake.clone()).await;
    let p = aws("aws-secrets-manager", SECRET, None);
    let s = sm_scope(&server, "acme/production/");
    let keys = p.list(&s).await.unwrap();
    assert_eq!(keys, vec![RemoteKey::named("API_KEY")]);
    let got = p.get(&s, &keys).await.unwrap();
    assert_eq!(got[0].value_str(), Some("one"));
    p.put(&s, vec![item("DB_URL", "postgres://x")])
        .await
        .unwrap();
    assert_eq!(
        fake.secrets
            .lock()
            .unwrap()
            .get("acme/production/DB_URL")
            .map(String::as_str),
        Some("postgres://x")
    );
    assert_eq!(fake.secrets.lock().unwrap()["other"], "theirs");
}

#[tokio::test]
async fn secrets_manager_restores_a_secret_scheduled_for_deletion() {
    let fake = Aws::default();
    fake.secrets
        .lock()
        .unwrap()
        .insert("app/TOKEN".into(), "old".into());
    fake.deleted.lock().unwrap().insert("app/TOKEN".into());
    let server = serve(fake.clone()).await;
    let p = aws("aws-secrets-manager", SECRET, None);
    let s = sm_scope(&server, "app/");
    assert!(p.list(&s).await.unwrap().is_empty());
    p.put(&s, vec![item("TOKEN", "new")]).await.unwrap();
    assert!(fake.deleted.lock().unwrap().is_empty());
    assert_eq!(fake.secrets.lock().unwrap()["app/TOKEN"], "new");
    assert_eq!(
        *fake.calls.lock().unwrap(),
        [
            "secretsmanager.ListSecrets",
            "secretsmanager.CreateSecret",
            "secretsmanager.DescribeSecret",
            "secretsmanager.RestoreSecret",
            "secretsmanager.PutSecretValue",
        ]
    );
}

/// A key removed and added back finds its secret scheduled for deletion, and out of the listing. The write after the
/// restore can fail; the old value is live again by then, so the next try writes over it instead of taking the secret
/// for someone else's.
#[tokio::test]
async fn a_sync_restores_a_secret_scheduled_for_deletion_and_finishes_a_throttled_write() {
    for attempts in [4, 1] {
        let fake = Aws::default();
        fake.secrets
            .lock()
            .unwrap()
            .insert("app/TOKEN".into(), "old".into());
        fake.deleted.lock().unwrap().insert("app/TOKEN".into());
        fake.throttled
            .lock()
            .unwrap()
            .insert("PutSecretValue".into());
        let server = serve(fake.clone()).await;
        let p = aws("aws-secrets-manager", SECRET, None);
        let s = sm_scope(&server, "app/");
        let want = [("TOKEN".to_owned(), SecretBytes::new(b"new".to_vec()))];
        let mut managed = BTreeSet::new();
        let retry = runtime::Retry {
            attempts,
            base: std::time::Duration::from_millis(1),
            ..runtime::Retry::default()
        };
        // Out of tries in the first run, the second one finishes it.
        for run in 1..=2 {
            let listed = p.list(&s).await.unwrap();
            let plan = runtime::plan_sync(
                p.manifest(),
                &runtime::SyncOptions::default(),
                &runtime::SyncNames::default(),
                &want,
                &listed,
                None,
                &managed,
            )
            .unwrap();
            let r = runtime::apply_sync(&p, &s, &plan, &want, &managed, retry)
                .await
                .unwrap();
            assert!(r.managed.contains("TOKEN"));
            assert_eq!(r.failed.is_empty(), attempts > 1 || run == 2);
            managed = r.managed;
        }
        assert_eq!(fake.secrets.lock().unwrap()["app/TOKEN"], "new");
    }
}

#[tokio::test]
async fn secrets_manager_lists_every_page() {
    let fake = Aws::default();
    fake.secrets
        .lock()
        .unwrap()
        .extend((0..250).map(|i| (format!("p/K{i:03}"), "v".to_owned())));
    let server = serve(fake.clone()).await;
    let keys = aws("aws-secrets-manager", SECRET, None)
        .list(&sm_scope(&server, "p/"))
        .await
        .unwrap();
    assert_eq!(keys.len(), 250);
}

#[tokio::test]
async fn parameter_store_lists_only_direct_children_on_every_page() {
    let fake = Aws::default();
    {
        let mut p = fake.params.lock().unwrap();
        p.extend((0..25).map(|i| (format!("/app/prod/K{i:02}"), "v".to_owned())));
        p.insert("/app/prod/nested/DEEP".into(), "v".into());
        p.insert("/app/production/OTHER".into(), "v".into());
    }
    let server = serve(fake.clone()).await;
    let p = aws("aws-parameter-store", SECRET, None);
    let s = ssm_scope(&server, "/app/prod/");
    let keys = p.list(&s).await.unwrap();
    assert_eq!(keys.len(), 25);
    assert!(keys.iter().all(|k| k.name.starts_with('K')));
    // Values are read ten at a time.
    let got = p.get(&s, &keys).await.unwrap();
    assert_eq!(got.len(), 25);
    p.delete(&s, &keys).await.unwrap();
    let left: Vec<String> = fake.params.lock().unwrap().keys().cloned().collect();
    assert_eq!(left, ["/app/prod/nested/DEEP", "/app/production/OTHER"]);
}

#[tokio::test]
async fn secrets_manager_reports_a_refused_delete_and_accepts_one_already_scheduled() {
    let fake = Aws::default();
    fake.secrets.lock().unwrap().extend([
        ("app/REPLICATED".to_owned(), "v".to_owned()),
        ("app/PENDING".to_owned(), "v".to_owned()),
    ]);
    fake.replicated
        .lock()
        .unwrap()
        .insert("app/REPLICATED".into());
    fake.deleted.lock().unwrap().insert("app/PENDING".into());
    let server = serve(fake.clone()).await;
    let p = aws("aws-secrets-manager", SECRET, None);
    let s = sm_scope(&server, "app/");
    assert_eq!(
        err(p.delete(&s, &[RemoteKey::named("REPLICATED")]).await),
        ProviderError::Invalid
    );
    assert!(!fake.deleted.lock().unwrap().contains("app/REPLICATED"));
    p.delete(&s, &[RemoteKey::named("PENDING")]).await.unwrap();
    // A secret scheduled for deletion reads as gone.
    assert!(
        p.get(&s, &[RemoteKey::named("PENDING")])
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn parameter_store_at_the_root_path() {
    let fake = Aws::default();
    let server = serve(fake.clone()).await;
    let p = aws("aws-parameter-store", SECRET, None);
    let s = ssm_scope(&server, "/");
    p.put(&s, vec![item("API_KEY", "one")]).await.unwrap();
    assert_eq!(fake.params.lock().unwrap()["/API_KEY"], "one");
    assert_eq!(p.list(&s).await.unwrap(), vec![RemoteKey::named("API_KEY")]);
}

#[tokio::test]
async fn a_wrong_secret_key_is_an_auth_error() {
    let server = serve(Aws::default()).await;
    let p = aws("aws-secrets-manager", "not-the-key", None);
    assert_eq!(
        err(p.check(&sm_scope(&server, "a/")).await),
        ProviderError::Auth
    );
}

/// Before a sync names a path, a good key is told from a bad one even when its policy covers only its own paths.
#[tokio::test]
async fn parameter_store_checks_a_sign_in_without_a_path() {
    let no_path = |server: &MockServer| {
        Scope::new()
            .config("region", REGION)
            .config("endpoint", &server.uri())
    };
    for denied in [false, true] {
        let fake = Aws::default();
        *fake.describe_denied.lock().unwrap() = denied;
        let server = serve(fake).await;
        aws("aws-parameter-store", SECRET, None)
            .check(&no_path(&server))
            .await
            .unwrap();
        let wrong = aws("aws-parameter-store", "not-the-key", None);
        assert_eq!(
            err(wrong.check(&no_path(&server)).await),
            ProviderError::Auth
        );
    }
}

#[tokio::test]
async fn temporary_credentials_sign_their_session_token() {
    let fake = Aws {
        session_token: Some("FQoGZXIvYXdzE-session".into()),
        ..Aws::default()
    };
    let server = serve(fake).await;
    let s = ssm_scope(&server, "/x");
    aws("aws-parameter-store", SECRET, Some("FQoGZXIvYXdzE-session"))
        .check(&s)
        .await
        .unwrap();
    assert_eq!(
        err(aws("aws-parameter-store", SECRET, None).check(&s).await),
        ProviderError::Auth
    );
}

#[tokio::test]
async fn throttling_is_a_rate_limit() {
    let server = MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::any())
        .respond_with(error("ThrottlingException"))
        .mount(&server)
        .await;
    let p = aws("aws-parameter-store", SECRET, None);
    assert!(matches!(
        err(p.list(&ssm_scope(&server, "/x")).await),
        ProviderError::RateLimited { .. }
    ));
}

#[tokio::test]
async fn the_endpoint_must_be_an_aws_host() {
    let server = serve(Aws::default()).await;
    let p = AwsProvider::new(
        registry::find("aws-secrets-manager").unwrap(),
        ls_http::builder().unwrap().build().unwrap(),
        AuthContext::new("api-key")
            .with("access_key_id", Zeroizing::new(KEY_ID.into()))
            .with("secret_access_key", Zeroizing::new(SECRET.into())),
    )
    .unwrap()
    .allow_http_for_tests();
    assert_eq!(
        err(p.check(&sm_scope(&server, "a/")).await),
        ProviderError::EgressDenied
    );
    let s = Scope::new()
        .field("prefix", "a/")
        .config("region", REGION)
        .config("endpoint", "https://secrets.attacker.example");
    assert_eq!(err(p.check(&s).await), ProviderError::EgressDenied);
}

#[tokio::test]
async fn the_region_must_look_like_one() {
    let p = aws("aws-secrets-manager", SECRET, None);
    let bad = Scope::new()
        .field("prefix", "a/")
        .config("region", "us-east-1/../x");
    assert_eq!(err(p.check(&bad).await), ProviderError::Invalid);
    // Without an endpoint the adapter calls the regional AWS endpoint over https, which plain http tests cannot reach.
    let p = AwsProvider::new(
        registry::find("aws-parameter-store").unwrap(),
        ls_http::builder().unwrap().build().unwrap(),
        AuthContext::new("api-key").with("access_key_id", Zeroizing::new(KEY_ID.into())),
    );
    assert!(matches!(p, Err(ProviderError::Auth)));
}

/// A path with more parameters than a listing reads is an error, never the part that was read: a sync would take the
/// rest for new and write over them.
#[tokio::test]
async fn parameter_store_refuses_a_path_it_cannot_list_whole() {
    let fake = Aws::default();
    let fill = |n: usize| {
        let mut p = fake.params.lock().unwrap();
        p.extend((0..n).map(|i| (format!("/app/prod/K{i:05}"), "v".to_owned())));
    };
    let server = serve(fake.clone()).await;
    let p = aws("aws-parameter-store", SECRET, None);
    let s = ssm_scope(&server, "/app/prod");
    fill(2000);
    assert_eq!(p.list(&s).await.unwrap().len(), 2000);
    fill(2001);
    assert_eq!(err(p.list(&s).await), ProviderError::TooManyEntries);
    // The connection itself is fine.
    p.check(&s).await.unwrap();
}

#[tokio::test]
async fn a_new_entry_never_replaces_one_that_exists() {
    let fake = Aws::default();
    fake.params
        .lock()
        .unwrap()
        .insert("/app/KEY".into(), "theirs".into());
    fake.secrets
        .lock()
        .unwrap()
        .insert("app/KEY".into(), "theirs".into());
    let server = serve(fake.clone()).await;
    for (provider, s) in [
        ("aws-parameter-store", ssm_scope(&server, "/app")),
        ("aws-secrets-manager", sm_scope(&server, "app/")),
    ] {
        let p = aws(provider, SECRET, None);
        assert_eq!(
            err(p.put_new(&s, vec![item("KEY", "ours")]).await),
            ProviderError::Conflict,
            "{provider}"
        );
        p.put_new(&s, vec![item("OTHER", "ours")]).await.unwrap();
    }
    assert_eq!(fake.params.lock().unwrap()["/app/KEY"], "theirs");
    assert_eq!(fake.params.lock().unwrap()["/app/OTHER"], "ours");
    assert_eq!(fake.secrets.lock().unwrap()["app/KEY"], "theirs");
    assert_eq!(fake.secrets.lock().unwrap()["app/OTHER"], "ours");
}
