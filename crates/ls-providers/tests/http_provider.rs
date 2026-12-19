//! The declarative HTTP adapter against a fake REST store (wiremock), through the conformance suite and the runtime.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use ls_providers::manifest::Manifest;
use ls_providers::runtime::{self, Retry, SyncNames, SyncOptions};
use ls_providers::testing::conformance;
use ls_providers::{
    AuthContext, HttpProvider, Provider, ProviderError, RemoteKey, Scope, SecretBytes,
};
use serde_json::{Value, json};
use wiremock::matchers::{header, method, path_regex};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};
use zeroize::Zeroizing;

const TOKEN: &str = "t0ken-for-tests";

/// A tiny env-var API: entries by id, a paginated listing (two per page), upsert by key, delete by id.
#[derive(Clone, Default)]
struct Store(Arc<Mutex<BTreeMap<String, (String, String)>>>); // id -> (key, value)

impl Respond for Store {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let mut s = self.0.lock().unwrap();
        let path = req.url.path().to_owned();
        let tail = path.rsplit('/').next().unwrap_or_default().to_owned();
        match (req.method.as_str(), tail.as_str()) {
            ("GET", "env") => {
                let page: usize = req
                    .url
                    .query_pairs()
                    .find(|(k, _)| k == "cursor")
                    .map(|(_, v)| v.parse().unwrap())
                    .unwrap_or(0);
                let all: Vec<Value> = s
                    .iter()
                    .map(|(id, (k, v))| json!({"id": id, "key": k, "value": v, "comment": "c"}))
                    .collect();
                let chunk: Vec<Value> = all.iter().skip(page * 2).take(2).cloned().collect();
                let next = if all.len() > (page + 1) * 2 {
                    json!((page + 1).to_string())
                } else {
                    Value::Null
                };
                ResponseTemplate::new(200)
                    .set_body_json(json!({"envs": chunk, "pagination": {"next": next}}))
            }
            ("POST", "env") => {
                let b: Value = serde_json::from_slice(&req.body).unwrap();
                let (k, v) = (
                    b["key"].as_str().unwrap().to_owned(),
                    b["value"].as_str().unwrap().to_owned(),
                );
                if b["target"] != json!(["production"]) {
                    return ResponseTemplate::new(422);
                }
                let id = s
                    .iter()
                    .find(|(_, (key, _))| *key == k)
                    .map(|(id, _)| id.clone());
                let id = id.unwrap_or_else(|| format!("e{}", s.len() + 100));
                s.insert(id.clone(), (k, v));
                ResponseTemplate::new(201).set_body_json(json!({"created": {"id": id}}))
            }
            ("PATCH", id) => match s.get_mut(id) {
                Some(e) => {
                    let b: Value = serde_json::from_slice(&req.body).unwrap();
                    e.1 = b["value"].as_str().unwrap().to_owned();
                    ResponseTemplate::new(200).set_body_json(json!({"id": id}))
                }
                None => ResponseTemplate::new(404),
            },
            ("GET", id) => match s.get(id) {
                Some((_, v)) => {
                    ResponseTemplate::new(200).set_body_json(json!({"env": {"value": v}}))
                }
                None => ResponseTemplate::new(404),
            },
            ("DELETE", id) => match s.remove(id) {
                Some(_) => ResponseTemplate::new(204),
                None => ResponseTemplate::new(404),
            },
            _ => ResponseTemplate::new(400),
        }
    }
}

async fn server(store: &Store) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(path_regex(r"^/api/v1/projects/[^/]+/env(/[^/]+)?$"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(store.clone())
        .mount(&server)
        .await;
    Mock::given(path_regex(".*"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    server
}

/// `upsert`: one `put` call and values in the listing. `split`: create + update by id, `get` by id.
fn manifest(style: &str) -> Arc<Manifest> {
    let ops = if style == "upsert" {
        r#"
[ops.check]
request = { path = "/me" }

[ops.list]
request = { path = "/v1/projects/{{scope.project}}/env" }
items = "$.envs[*]"
key = "$.key"
value = "$.value"
remote_id = "$.id"
metadata = { comment = "$.comment" }
paginate = { next = "$.pagination.next", param = "cursor" }

[ops.put]
request = { method = "POST", path = "/v1/projects/{{scope.project}}/env", body = { key = "{{key}}", value = "{{value}}", target = ["{{scope.target}}"] } }
remote_id = "$.created.id"

[ops.delete]
request = { method = "DELETE", path = "/v1/projects/{{scope.project}}/env/{{remote_id}}" }
"#
    } else {
        r#"
[ops.check]
request = { path = "/me" }

[ops.list]
request = { path = "/v1/projects/{{scope.project}}/env" }
items = "$.envs[*]"
key = "$.key"
remote_id = "$.id"
paginate = { next = "$.pagination.next", param = "cursor" }

[ops.get]
request = { path = "/v1/projects/{{scope.project}}/env/{{remote_id}}" }
value = "$.env.value"

[ops.create]
request = { method = "POST", path = "/v1/projects/{{scope.project}}/env", body = { key = "{{key}}", value = "{{value}}", target = ["{{scope.target}}"] } }
remote_id = "$.created.id"

[ops.update]
request = { method = "PATCH", path = "/v1/projects/{{scope.project}}/env/{{remote_id}}", body = { value = "{{value}}" } }

[ops.delete]
request = { method = "DELETE", path = "/v1/projects/{{scope.project}}/env/{{remote_id}}" }
"#
    };
    let src = format!(
        r#"
id = "fake-{style}"
name = "Fake store"
category = "hosting"
egress = ["config:instance_url"]
base_url = "{{{{config.instance_url}}}}/api"
config = [{{ name = "instance_url", label = "Instance URL" }}]
scope = {{ fields = [{{ name = "project", label = "Project" }}, {{ name = "target", label = "Target", enum = ["production", "preview"] }}] }}

[capabilities]
import = true
sync_out = true
delete = true
reference = true
metadata = ["comment"]

[naming]
allowed = "^[A-Z_][A-Z0-9_]*$"
max_len = 64
case = "upper"

[[auth]]
method = "api-key"
fields = [{{ name = "token", label = "API token", secret = true }}]
headers = {{ Authorization = "Bearer {{{{auth.token}}}}" }}

[limits]
rps = 500.0
{ops}"#
    );
    Arc::new(Manifest::parse(&src).expect("test manifest parses"))
}

fn provider(m: Arc<Manifest>, token: &str) -> HttpProvider {
    let client = ls_http::builder().unwrap().build().unwrap();
    HttpProvider::new(
        m,
        client,
        AuthContext::new("api-key").with("token", Zeroizing::new(token.to_owned())),
    )
    .unwrap()
    .allow_http_for_tests()
}

fn scope(server: &MockServer) -> Scope {
    Scope::new()
        .field("project", "p 1/x")
        .field("target", "production")
        .config("instance_url", &server.uri())
}

#[tokio::test]
async fn upsert_style_passes_conformance() {
    let store = Store::default();
    let server = server(&store).await;
    conformance(&provider(manifest("upsert"), TOKEN), &scope(&server)).await;
}

#[tokio::test]
async fn split_style_passes_conformance() {
    let store = Store::default();
    let server = server(&store).await;
    conformance(&provider(manifest("split"), TOKEN), &scope(&server)).await;
}

#[tokio::test]
async fn listing_follows_pages_and_reads_metadata() {
    let store = Store::default();
    for i in 0..5 {
        store
            .0
            .lock()
            .unwrap()
            .insert(format!("e{i}"), (format!("K{i}"), format!("v{i}")));
    }
    let server = server(&store).await;
    let keys = provider(manifest("upsert"), TOKEN)
        .list(&scope(&server))
        .await
        .unwrap();
    assert_eq!(
        keys.iter().map(|k| k.name.as_str()).collect::<Vec<_>>(),
        ["K0", "K1", "K2", "K3", "K4"]
    );
    assert_eq!(keys[0].remote_id.as_deref(), Some("e0"));
    assert_eq!(
        keys[0].metadata.get("comment").map(String::as_str),
        Some("c")
    );
}

#[tokio::test]
async fn a_refused_credential_is_auth_and_carries_no_text() {
    let store = Store::default();
    let server = server(&store).await;
    let err = provider(manifest("upsert"), "wrong")
        .list(&scope(&server))
        .await
        .unwrap_err();
    assert_eq!(err, ProviderError::Auth);
    assert_eq!(format!("{err} {err:?}"), "auth Auth");
}

#[tokio::test]
async fn status_codes_map_to_fixed_kinds() {
    for (status, want) in [
        (
            429,
            ProviderError::RateLimited {
                retry_after: Some(std::time::Duration::from_secs(7)),
            },
        ),
        (500, ProviderError::Transient),
        (422, ProviderError::Invalid),
        (404, ProviderError::NotFound),
        (409, ProviderError::Conflict),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(status)
                    .insert_header("retry-after", "7")
                    .set_body_string("secret-echo-value"),
            )
            .mount(&server)
            .await;
        let err = provider(manifest("upsert"), TOKEN)
            .list(&scope(&server))
            .await
            .unwrap_err();
        assert_eq!(err, want, "status {status}");
        assert!(!format!("{err:?}").contains("secret-echo-value"));
    }
}

#[tokio::test]
async fn a_next_page_url_on_another_host_is_refused() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"envs": [], "next": "https://elsewhere.example/steal"})),
        )
        .mount(&server)
        .await;
    let src = r#"
id = "fake-next"
name = "Fake"
category = "other"
egress = ["config:instance_url"]
base_url = "{{config.instance_url}}"
config = [{ name = "instance_url", label = "Instance URL" }]
[capabilities]
import = true
[[auth]]
method = "api-key"
fields = [{ name = "token", label = "Token", secret = true }]
headers = { Authorization = "Bearer {{auth.token}}" }
[ops.check]
request = { path = "/me" }

[ops.list]
request = { path = "/env" }
items = "$.envs[*]"
key = "$.key"
value = "$.value"
paginate = { next = "$.next" }
"#;
    let p = provider(Arc::new(Manifest::parse(src).unwrap()), TOKEN);
    let s = Scope::new().config("instance_url", &server.uri());
    assert_eq!(p.list(&s).await.unwrap_err(), ProviderError::EgressDenied);
}

#[tokio::test]
async fn sync_through_the_runtime_leaves_unmanaged_keys_alone() {
    let store = Store::default();
    store
        .0
        .lock()
        .unwrap()
        .insert("e1".into(), ("THEIRS".into(), "keep-me".into()));
    let server = server(&store).await;
    let p = provider(manifest("upsert"), TOKEN);
    let s = scope(&server);
    let desired = vec![
        ("API_KEY".to_owned(), SecretBytes::new(b"one".to_vec())),
        ("THEIRS".to_owned(), SecretBytes::new(b"ours".to_vec())),
        ("bad name".to_owned(), SecretBytes::new(b"x".to_vec())),
    ];
    let remote = p.list(&s).await.unwrap();
    let values: BTreeMap<String, SecretBytes> = p
        .get(&s, &remote)
        .await
        .unwrap()
        .into_iter()
        .map(|i| (i.key.name.clone(), i.value))
        .collect();
    let opts = SyncOptions::default();
    let plan = runtime::plan_sync(
        p.manifest(),
        &opts,
        &SyncNames::default(),
        &desired,
        &remote,
        Some(&values),
        &BTreeSet::new(),
    )
    .unwrap();
    let actions: Vec<(&str, &str)> = plan
        .steps
        .iter()
        .map(|s| (s.remote.as_str(), s.action.slug()))
        .collect();
    assert_eq!(
        actions,
        [
            ("API_KEY", "create"),
            ("THEIRS", "skip_unmanaged"),
            ("bad name", "skip_invalid_name")
        ]
    );

    let report = runtime::apply_sync(&p, &s, &plan, &desired, &BTreeSet::new(), Retry::default())
        .await
        .unwrap();
    assert_eq!((report.created, report.skipped), (1, 2));
    let names: Vec<String> = store
        .0
        .lock()
        .unwrap()
        .values()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    assert!(names.contains(&"THEIRS=keep-me".to_owned()));
    assert!(names.contains(&"API_KEY=one".to_owned()));
    assert!(report.managed.contains("API_KEY") && !report.managed.contains("THEIRS"));
    assert!(report.remote_ids.contains_key("API_KEY"));

    // Removed in Locksmith: deleted on the provider because Locksmith manages it.
    let remote = p.list(&s).await.unwrap();
    let plan = runtime::plan_sync(
        p.manifest(),
        &opts,
        &SyncNames::default(),
        &[],
        &remote,
        None,
        &report.managed,
    )
    .unwrap();
    assert_eq!(plan.steps.len(), 1);
    let r2 = runtime::apply_sync(&p, &s, &plan, &[], &report.managed, Retry::default())
        .await
        .unwrap();
    assert_eq!(r2.deleted, 1);
    assert!(r2.managed.is_empty());
    assert_eq!(store.0.lock().unwrap().len(), 1);
    let _ = RemoteKey::named("unused");
}
