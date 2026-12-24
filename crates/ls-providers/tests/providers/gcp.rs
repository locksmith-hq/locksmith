//! Google Cloud Secret Manager v1 (https://cloud.google.com/secret-manager/docs/reference/rest): JSON over
//! `https://secretmanager.googleapis.com` with a bearer token, or `https://secretmanager.<region>.rep.googleapis.com`
//! for regional secrets under `/v1/projects/P/locations/L/secrets`.
//!
//! `GET .../secrets` (`pageSize`, `pageToken`) answers `secrets[].name`, a full resource name, and `nextPageToken`; an
//! empty project answers `{}`. `POST .../secrets?secretId=NAME` with a `replication` (none for a regional one) makes a
//! secret with no value, 409 when it exists. `POST .../secrets/NAME:addVersion` `{payload: {data: base64}}` is 404
//! without the secret. `GET .../versions/latest:access` answers `payload.data`, 404 with no version and 400
//! `FAILED_PRECONDITION` when the latest one is disabled. `DELETE` removes the secret and its versions at once.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ls_providers::manifest::Manifest;
use ls_providers::testing::conformance;
use ls_providers::{
    AuthContext, GcpSecretManagerProvider, Item, Provider, ProviderError, RemoteKey, Scope,
    SecretBytes, registry,
};
use serde_json::{Value, json};
use wiremock::{MockServer, Request, Respond, ResponseTemplate};
use zeroize::Zeroizing;

use super::*;

#[derive(Default)]
struct Project {
    /// Name to its versions, oldest first.
    secrets: BTreeMap<String, Vec<String>>,
    disabled: BTreeSet<String>,
    page: usize,
    /// New versions refused from now on, as when Google is unavailable.
    down: bool,
    creates: Vec<Value>,
}

#[derive(Clone, Default)]
struct Gcp(Arc<Mutex<Project>>);

fn error(status: u16, code: &str) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .set_body_json(json!({"error": {"code": status, "status": code, "message": "refused"}}))
}

fn ok(v: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(v)
}

impl Respond for Gcp {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let mut p = self.0.lock().unwrap();
        if !bearer_ok(req) {
            return error(401, "UNAUTHENTICATED");
        }
        let path = req.url.path();
        let regional = "/v1/projects/acme-production/locations/europe-west3/secrets";
        let Some(rest) = path
            .strip_prefix("/v1/projects/acme-production/secrets")
            .or_else(|| path.strip_prefix(regional))
        else {
            return error(403, "PERMISSION_DENIED");
        };
        let is_regional = path.starts_with(regional);
        let rest = rest.trim_start_matches('/');
        match (req.method.as_str(), rest) {
            ("GET", "") => {
                let from: usize = query(req, "pageToken").map_or(0, |t| t.parse().unwrap());
                let asked: usize = query(req, "pageSize").unwrap().parse().unwrap();
                let size = if p.page == 0 {
                    asked
                } else {
                    p.page.min(asked)
                };
                if p.secrets.is_empty() {
                    return ok(json!({}));
                }
                let names: Vec<Value> = p
                    .secrets
                    .keys()
                    .skip(from)
                    .take(size)
                    .map(|n| json!({"name": format!("projects/1234/secrets/{n}")}))
                    .collect();
                let mut v = json!({ "secrets": names });
                if from + size < p.secrets.len() {
                    v["nextPageToken"] = json!((from + size).to_string());
                }
                ok(v)
            }
            ("POST", "") => {
                let name = query(req, "secretId").unwrap();
                let secret = json_body(req).unwrap();
                if secret.get("replication").is_some() == is_regional {
                    return error(400, "INVALID_ARGUMENT");
                }
                if p.secrets.contains_key(&name) {
                    return error(409, "ALREADY_EXISTS");
                }
                p.creates.push(secret);
                p.secrets.insert(name, Vec::new());
                ok(json!({}))
            }
            ("POST", r) => {
                let Some(name) = r.strip_suffix(":addVersion") else {
                    return error(404, "NOT_FOUND");
                };
                let data = json_body(req).unwrap()["payload"]["data"]
                    .as_str()
                    .map(|d| STANDARD.decode(d).unwrap())
                    .unwrap();
                let down = p.down;
                match p.secrets.get_mut(name) {
                    Some(_) if down => error(503, "UNAVAILABLE"),
                    Some(v) => {
                        v.push(String::from_utf8(data).unwrap());
                        ok(json!({"state": "ENABLED"}))
                    }
                    None => error(404, "NOT_FOUND"),
                }
            }
            ("GET", r) => {
                let Some(name) = r.strip_suffix("/versions/latest:access") else {
                    return error(404, "NOT_FOUND");
                };
                if p.disabled.contains(name) {
                    return error(400, "FAILED_PRECONDITION");
                }
                match p.secrets.get(name).and_then(|v| v.last()) {
                    Some(v) => ok(json!({"payload": {"data": STANDARD.encode(v)}})),
                    None => error(404, "NOT_FOUND"),
                }
            }
            ("DELETE", name) => match p.secrets.remove(name) {
                Some(_) => ok(json!({})),
                None => error(404, "NOT_FOUND"),
            },
            _ => error(404, "NOT_FOUND"),
        }
    }
}

/// The built-in manifest pointed at the fake: only its host changes.
fn at_fake(server: &MockServer) -> Arc<Manifest> {
    let src = registry::BUILTIN
        .iter()
        .find(|(i, _)| *i == "gcp-secret-manager")
        .unwrap()
        .1;
    let fake = src
        .replace(
            r#"egress = ["secretmanager.googleapis.com", "*.rep.googleapis.com"]"#,
            r#"egress = ["127.0.0.1"]"#,
        )
        .replace("https://secretmanager.googleapis.com", &server.uri());
    let m = Manifest::parse(&fake).unwrap();
    assert_eq!(m.egress, ["127.0.0.1"]);
    assert_eq!(m.base_url.as_deref(), Some(server.uri().as_str()));
    Arc::new(m)
}

fn gcp(m: Arc<Manifest>, token: &str) -> GcpSecretManagerProvider {
    GcpSecretManagerProvider::new(
        m,
        ls_http::builder().unwrap().build().unwrap(),
        AuthContext::new("gcp-service-account-key").with("token", Zeroizing::new(token.into())),
    )
    .unwrap()
    .allow_http_for_tests()
}

fn scope() -> Scope {
    Scope::new().field("project_id", "acme-production")
}

fn item(name: &str, value: &str) -> Item {
    Item::new(
        RemoteKey::named(name),
        SecretBytes::new(value.as_bytes().to_vec()),
    )
}

#[tokio::test]
async fn passes_conformance_for_global_and_regional_secrets() {
    for scope in [scope(), scope().field("location", "europe-west3")] {
        let fake = Gcp::default();
        let server = serve(fake.clone()).await;
        let p = gcp(at_fake(&server), TOKEN);
        conformance(&p, &scope).await;
        assert!(!fake.0.lock().unwrap().creates.is_empty());
    }
}

#[tokio::test]
async fn a_new_value_is_a_new_version_and_the_same_value_is_not() {
    let fake = Gcp::default();
    let server = serve(fake.clone()).await;
    let p = gcp(at_fake(&server), TOKEN);
    p.put(&scope(), vec![item("DB_URL", "one")]).await.unwrap();
    p.put(&scope(), vec![item("DB_URL", "two")]).await.unwrap();
    // The sync could not compare this key, so it writes it again: no second version, which Google would bill.
    p.put(&scope(), vec![item("DB_URL", "two")]).await.unwrap();
    assert_eq!(fake.0.lock().unwrap().secrets["DB_URL"], ["one", "two"]);
    // An older value brought back is a change.
    p.put(&scope(), vec![item("DB_URL", "one")]).await.unwrap();
    let f = fake.0.lock().unwrap();
    assert_eq!(f.secrets["DB_URL"], ["one", "two", "one"]);
    assert_eq!(f.creates, [json!({"replication": {"automatic": {}}})]);
}

#[tokio::test]
async fn a_secret_made_without_its_value_is_unfinished_and_one_too_large_is_never_made() {
    let fake = Gcp::default();
    let server = serve(fake.clone()).await;
    let p = gcp(at_fake(&server), TOKEN);
    let large = "x".repeat(64 * 1024 + 1);
    assert_eq!(
        err(p.put(&scope(), vec![item("BIG", &large)]).await),
        ProviderError::Invalid
    );
    assert!(fake.0.lock().unwrap().secrets.is_empty());
    fake.0.lock().unwrap().down = true;
    assert_eq!(
        err(p.put(&scope(), vec![item("DB_URL", "v")]).await),
        ProviderError::Unfinished
    );
    assert!(fake.0.lock().unwrap().secrets["DB_URL"].is_empty());
}

#[tokio::test]
async fn lists_every_page_and_skips_secrets_with_no_readable_value() {
    let fake = Gcp::default();
    let server = serve(fake.clone()).await;
    let p = gcp(at_fake(&server), TOKEN);
    {
        let mut f = fake.0.lock().unwrap();
        f.page = 10;
        for i in 0..25 {
            f.secrets
                .insert(format!("KEY_{i:02}"), vec![format!("v{i}")]);
        }
        f.secrets.insert("EMPTY".into(), Vec::new());
        f.disabled.insert("KEY_01".into());
    }
    let keys = p.list(&scope()).await.unwrap();
    assert_eq!(keys.len(), 26);
    let got = p.get(&scope(), &keys).await.unwrap();
    assert_eq!(got.len(), 24);
    assert!(
        got.iter()
            .all(|i| i.key.name != "EMPTY" && i.key.name != "KEY_01")
    );
}

#[tokio::test]
async fn checking_a_connection_calls_no_project() {
    let server = serve(Gcp::default()).await;
    let p = gcp(at_fake(&server), TOKEN);
    p.check(&Scope::new()).await.unwrap();
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn refusals_are_kinds_and_a_region_is_only_a_region() {
    let server = serve(Gcp::default()).await;
    let m = at_fake(&server);
    assert_eq!(
        gcp(m.clone(), "wrong").list(&scope()).await.err(),
        Some(ProviderError::Auth)
    );
    let region_only = Scope::new().field("location", "europe-west1");
    assert_eq!(
        gcp(m.clone(), TOKEN).list(&region_only).await.err(),
        Some(ProviderError::Invalid)
    );
    let other = Scope::new().field("project_id", "someone-else");
    assert!(gcp(m, TOKEN).list(&other).await.is_err());
    let real = gcp(registry::find("gcp-secret-manager").unwrap(), TOKEN);
    for location in ["evil.example/", "a.evil.example#", "a@b", "x/../y"] {
        let s = scope().field("location", location);
        assert_eq!(
            real.list(&s).await.err(),
            Some(ProviderError::Invalid),
            "{location}"
        );
    }
}

#[tokio::test]
async fn a_new_secret_never_adds_a_version_to_one_that_exists() {
    let fake = Gcp::default();
    let server = serve(fake.clone()).await;
    let p = gcp(at_fake(&server), TOKEN);
    fake.0
        .lock()
        .unwrap()
        .secrets
        .insert("DB_URL".into(), vec!["theirs".into()]);
    assert_eq!(
        err(p.put_new(&scope(), vec![item("DB_URL", "ours")]).await),
        ProviderError::Conflict
    );
    p.put_new(&scope(), vec![item("NEW", "ours")])
        .await
        .unwrap();
    let f = fake.0.lock().unwrap();
    assert_eq!(f.secrets["DB_URL"], ["theirs"]);
    assert_eq!(f.secrets["NEW"], ["ours"]);
}
