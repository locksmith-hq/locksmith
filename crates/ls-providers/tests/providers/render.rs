//! Render service environment variables (https://api-docs.render.com/reference/get-env-vars-for-service,
//! https://api-docs.render.com/reference/update-env-var, and the delete operation in Render's public OpenAPI file):
//! `GET /v1/services/{serviceId}/env-vars?limit=&cursor=` answers an array of `{envVar: {key, value}, cursor}`
//! (`limit` 1 to 100, default 20; a page starts after the entry whose `cursor` is sent); `PUT .../env-vars/{key}`
//! with `{value}` (or `{generateValue}`) adds or updates one and answers 200 with `{key, value}`; DELETE answers 204.
//! API keys go in `Authorization: Bearer`.

use std::sync::{Arc, Mutex};

use ls_providers::testing::conformance;
use ls_providers::{Item, Provider, ProviderError, RemoteKey, Scope, SecretBytes};
use serde_json::{Value, json};
use wiremock::{MockServer, Request, Respond, ResponseTemplate};

use super::*;

/// A service id and its variables, in the order they were added.
type Service = (String, Vec<(String, String)>);

/// Variables per service, in the order they were added. Only services in the list exist.
#[derive(Clone, Default)]
pub struct Render(pub Arc<Mutex<Vec<Service>>>);

fn message(status: u16, m: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({"id": status.to_string(), "message": m}))
}

impl Render {
    pub fn with_service(id: &str) -> Self {
        let r = Self::default();
        r.0.lock().unwrap().push((id.to_owned(), Vec::new()));
        r
    }

    pub fn seed(&self, service: &str, key: &str, value: &str) {
        let mut s = self.0.lock().unwrap();
        let vars = &mut s.iter_mut().find(|(id, _)| id == service).unwrap().1;
        vars.push((key.into(), value.into()));
    }

    pub fn value(&self, service: &str, key: &str) -> Option<String> {
        let s = self.0.lock().unwrap();
        let vars = &s.iter().find(|(id, _)| id == service)?.1;
        vars.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
    }
}

impl Respond for Render {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        if !bearer_ok(req) {
            return message(401, "unauthorized");
        }
        let Some(seg) = segments(req, "/v1/services") else {
            return message(404, "not found");
        };
        let (service, key) = match seg.as_slice() {
            [id, "env-vars", rest @ ..] if rest.len() <= 1 => {
                (decode(id), rest.first().map(|k| decode(k)))
            }
            _ => return message(404, "not found"),
        };
        let mut services = self.0.lock().unwrap();
        let Some((_, vars)) = services.iter_mut().find(|(id, _)| *id == service) else {
            return message(404, "service not found");
        };
        match (req.method.as_str(), key) {
            ("GET", None) => {
                let limit: usize = match query(req, "limit").map(|l| l.parse()) {
                    None => 20,
                    Some(Ok(n)) if (1..=100).contains(&n) => n,
                    _ => return message(400, "limit must be between 1 and 100"),
                };
                let start = match query(req, "cursor") {
                    None => 0,
                    Some(c) => match vars.iter().position(|(k, _)| format!("cur_{k}") == c) {
                        Some(i) => i + 1,
                        None => return message(400, "invalid cursor"),
                    },
                };
                let page: Vec<Value> = vars
                    .iter()
                    .skip(start)
                    .take(limit)
                    .map(|(k, v)| json!({"envVar": {"key": k, "value": v}, "cursor": format!("cur_{k}")}))
                    .collect();
                ResponseTemplate::new(200).set_body_json(page)
            }
            ("PUT", Some(k)) => {
                let Some(b) = json_body(req).filter(|_| is_json(req)) else {
                    return message(400, "invalid JSON body");
                };
                let value = match (text(&b, "value"), b.get("generateValue")) {
                    (Some(v), None) => v.to_owned(),
                    (None, Some(Value::Bool(true))) => "generated".to_owned(),
                    _ => return message(400, "one of value or generateValue is required"),
                };
                match vars.iter_mut().find(|(key, _)| *key == k) {
                    Some(e) => e.1 = value.clone(),
                    None => vars.push((k.clone(), value.clone())),
                }
                ResponseTemplate::new(200).set_body_json(json!({"key": k, "value": value}))
            }
            ("DELETE", Some(k)) => match vars.iter().position(|(key, _)| *key == k) {
                Some(i) => {
                    vars.remove(i);
                    ResponseTemplate::new(204)
                }
                None => message(404, "environment variable not found"),
            },
            _ => message(405, "method not allowed"),
        }
    }
}

const SERVICE: &str = "srv-d0abc123xyz";

fn scope(server: &MockServer, service: &str) -> Scope {
    Scope::new()
        .field("service_id", service)
        .config(FAKE_URL, &server.uri())
}

fn p() -> HttpProvider {
    provider("render", "api_key")
}

#[tokio::test]
async fn passes_conformance() {
    let server = serve(Render::with_service(SERVICE)).await;
    conformance(&p(), &scope(&server, SERVICE)).await;
}

#[tokio::test]
async fn imports_every_page_by_cursor() {
    let fake = Render::with_service(SERVICE);
    for i in 0..250 {
        fake.seed(SERVICE, &format!("K{i:03}"), &format!("v{i}"));
    }
    let server = serve(fake).await;
    let s = scope(&server, SERVICE);
    let listed = p().list(&s).await.unwrap();
    assert_eq!(listed.len(), 250);
    let got = p()
        .get(&s, &[RemoteKey::named("K000"), RemoteKey::named("K249")])
        .await
        .unwrap();
    let mut got: Vec<(String, String)> = got
        .iter()
        .map(|i| (i.key.name.clone(), i.value_str().unwrap().to_owned()))
        .collect();
    got.sort();
    assert_eq!(
        got,
        [("K000".into(), "v0".into()), ("K249".into(), "v249".into())]
    );
}

#[tokio::test]
async fn writes_only_its_own_service() {
    let fake = Render::with_service(SERVICE);
    fake.0.lock().unwrap().push((
        "srv-other".into(),
        vec![("API_KEY".into(), "theirs".into())],
    ));
    let server = serve(fake.clone()).await;
    p().put(
        &scope(&server, SERVICE),
        vec![Item::new(
            RemoteKey::named("API_KEY"),
            SecretBytes::new(b"ours".to_vec()),
        )],
    )
    .await
    .unwrap();
    assert_eq!(fake.value(SERVICE, "API_KEY").as_deref(), Some("ours"));
    assert_eq!(
        fake.value("srv-other", "API_KEY").as_deref(),
        Some("theirs")
    );
}

#[tokio::test]
async fn maps_refusals_missing_services_and_rate_limits() {
    let server = serve(Render::with_service(SERVICE)).await;
    let bad = provider_with("render", "api_key", "wrong");
    assert_eq!(
        bad.list(&scope(&server, SERVICE)).await.unwrap_err(),
        ProviderError::Auth
    );
    assert_eq!(
        p().list(&scope(&server, "srv-gone")).await.unwrap_err(),
        ProviderError::NotFound
    );
    fail_once(&server, 429, None).await;
    assert_eq!(
        p().list(&scope(&server, SERVICE)).await.unwrap_err(),
        ProviderError::RateLimited { retry_after: None }
    );
}
