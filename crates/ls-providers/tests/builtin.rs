//! Built-in manifests against fakes of their providers' APIs, as their public docs describe them.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use ls_providers::registry;
use ls_providers::testing::conformance;
use ls_providers::{AuthContext, HttpProvider, Item, Provider, RemoteKey, Scope, SecretBytes};
use serde_json::{Value, json};
use wiremock::matchers::{header, method, path, path_regex};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};
use zeroize::Zeroizing;

const TOKEN: &str = "t0ken-for-tests";

fn provider(id: &str) -> HttpProvider {
    let client = ls_http::builder().unwrap().build().unwrap();
    HttpProvider::new(
        registry::find(id).expect("built-in manifest"),
        client,
        AuthContext::new("api-key").with("token", Zeroizing::new(TOKEN.to_owned())),
    )
    .unwrap()
    .allow_http_for_tests()
}

/// GitLab project variables: one entry per (key, environment scope), addressed by key and a scope filter.
#[derive(Clone, Default)]
struct GitLab(Arc<Mutex<BTreeMap<(String, String), String>>>);

impl Respond for GitLab {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let mut s = self.0.lock().unwrap();
        let filter = req
            .url
            .query_pairs()
            .find(|(k, _)| k == "filter[environment_scope]")
            .map(|(_, v)| v.into_owned());
        let tail = req
            .url
            .path()
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_owned();
        let body = || serde_json::from_slice::<Value>(&req.body).unwrap_or(Value::Null);
        match (req.method.as_str(), tail.as_str()) {
            ("GET", "variables") => ResponseTemplate::new(200).set_body_json(
                s.iter()
                    .map(|((k, e), v)| json!({"key": k, "value": v, "environment_scope": e}))
                    .collect::<Vec<_>>(),
            ),
            ("POST", "variables") => {
                let b = body();
                let (k, e) = (
                    b["key"].as_str().unwrap(),
                    b["environment_scope"].as_str().unwrap(),
                );
                if b["raw"] != json!(true) {
                    return ResponseTemplate::new(400);
                }
                if s.contains_key(&(k.into(), e.into())) {
                    return ResponseTemplate::new(400)
                        .set_body_json(json!({"message": {"key": ["has already been taken"]}}));
                }
                s.insert((k.into(), e.into()), b["value"].as_str().unwrap().into());
                ResponseTemplate::new(201).set_body_json(json!({"key": k}))
            }
            ("PUT", key) => {
                let e = filter.unwrap_or_else(|| "*".into());
                match s.get_mut(&(key.into(), e)) {
                    Some(v) => {
                        *v = body()["value"].as_str().unwrap().into();
                        ResponseTemplate::new(200).set_body_json(json!({"key": key}))
                    }
                    None => ResponseTemplate::new(404),
                }
            }
            ("DELETE", key) => {
                match s.remove(&(key.into(), filter.unwrap_or_else(|| "*".into()))) {
                    Some(_) => ResponseTemplate::new(204),
                    None => ResponseTemplate::new(404),
                }
            }
            _ => ResponseTemplate::new(400),
        }
    }
}

async fn gitlab(store: &GitLab) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(path_regex(r"^/api/v4/projects/42/variables(/[^/]+)?$"))
        .and(header("private-token", TOKEN))
        .respond_with(store.clone())
        .mount(&server)
        .await;
    server
}

fn gitlab_scope(server: &MockServer, environment: &str) -> Scope {
    Scope::new()
        .field("project_id", "42")
        .field("environment", environment)
        .config("instance_url", &server.uri())
}

#[tokio::test]
async fn gitlab_passes_conformance_on_a_self_managed_instance() {
    let store = GitLab::default();
    let server = gitlab(&store).await;
    conformance(&provider("gitlab"), &gitlab_scope(&server, "staging")).await;
}

#[tokio::test]
async fn gitlab_writes_only_its_own_environment_scope() {
    let store = GitLab::default();
    store
        .0
        .lock()
        .unwrap()
        .insert(("OTHER".into(), "production".into()), "theirs".into());
    let server = gitlab(&store).await;
    let p = provider("gitlab");
    p.put(
        &gitlab_scope(&server, "staging"),
        vec![Item::new(
            RemoteKey::named("API_KEY"),
            SecretBytes::new(b"one".to_vec()),
        )],
    )
    .await
    .unwrap();
    let all = store.0.lock().unwrap().clone();
    assert_eq!(
        all.get(&("API_KEY".into(), "staging".into()))
            .map(String::as_str),
        Some("one")
    );
    assert_eq!(
        all.get(&("OTHER".into(), "production".into()))
            .map(String::as_str),
        Some("theirs")
    );
}

#[tokio::test]
async fn a_manifest_may_name_its_own_media_type() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/workspaces/ws-abc/vars"))
        .and(header("content-type", "application/vnd.api+json"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"data": {"id": "var-1"}})))
        .expect(1)
        .mount(&server)
        .await;
    let m = registry::find("terraform-cloud").unwrap();
    // Point the manifest at the fake: only its base URL changes.
    let src = registry::BUILTIN
        .iter()
        .find(|(id, _)| *id == "terraform-cloud")
        .unwrap()
        .1;
    let src = src
        .replace("egress = [\"app.terraform.io\"]", "egress = [\"config:instance_url\"]\nconfig = [{ name = \"instance_url\", label = \"URL\" }]")
        .replace("https://app.terraform.io/api/v2", "{{config.instance_url}}/api/v2");
    assert_eq!(m.id, "terraform-cloud");
    let client = ls_http::builder().unwrap().build().unwrap();
    let p = HttpProvider::new(
        Arc::new(ls_providers::manifest::Manifest::parse(&src).unwrap()),
        client,
        AuthContext::new("api-key").with("token", Zeroizing::new(TOKEN.to_owned())),
    )
    .unwrap()
    .allow_http_for_tests();
    let s = Scope::new()
        .field("workspace_id", "ws-abc")
        .config("instance_url", &server.uri());
    let out = p
        .put(
            &s,
            vec![Item::new(
                RemoteKey::named("API_KEY"),
                SecretBytes::new(b"one".to_vec()),
            )],
        )
        .await
        .unwrap();
    assert_eq!(out[0].remote_id.as_deref(), Some("var-1"));
}
