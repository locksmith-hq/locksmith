//! Databricks workspace secrets (https://docs.databricks.com/api/workspace/secrets, `listsecrets`, `putsecret`,
//! `deletesecret`): `GET /api/2.0/secrets/list?scope=` answers `secrets` (`key`, `last_updated_timestamp`, never a
//! value, and no `secrets` field at all for an empty scope); `POST /secrets/put` takes `scope`, `key` and exactly
//! one of `string_value` / `bytes_value` and overwrites; `POST /secrets/delete` takes `scope` and `key`. Keys are
//! letters, digits, `-`, `_` and `.`, up to 128. A missing scope or key is `RESOURCE_DOES_NOT_EXIST` (404). Tokens
//! go in `Authorization: Bearer`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use ls_providers::testing::conformance;
use ls_providers::{Item, Provider, ProviderError, RemoteKey, Scope, SecretBytes};
use serde_json::{Value, json};
use wiremock::{MockServer, Request, Respond, ResponseTemplate};

use super::*;

/// Values by secret scope, then key. Only scopes in the map exist.
#[derive(Clone, Default)]
pub struct Databricks(pub Arc<Mutex<BTreeMap<String, BTreeMap<String, String>>>>);

fn error(status: u16, code: &str, message: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({"error_code": code, "message": message}))
}

fn valid_key(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 128
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

impl Databricks {
    pub fn with_scope(scope: &str) -> Self {
        let d = Self::default();
        d.0.lock()
            .unwrap()
            .insert(scope.to_owned(), BTreeMap::new());
        d
    }

    pub fn value(&self, scope: &str, key: &str) -> Option<String> {
        self.0.lock().unwrap().get(scope)?.get(key).cloned()
    }
}

impl Respond for Databricks {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        if !bearer_ok(req) {
            return error(401, "UNAUTHENTICATED", "Invalid access token.");
        }
        let mut scopes = self.0.lock().unwrap();
        let missing = |s: &str| {
            error(
                404,
                "RESOURCE_DOES_NOT_EXIST",
                &format!("Scope {s} does not exist!"),
            )
        };
        match (req.method.as_str(), req.url.path()) {
            ("GET", "/api/2.0/secrets/list") => {
                let Some(scope) = query(req, "scope") else {
                    return error(
                        400,
                        "INVALID_PARAMETER_VALUE",
                        "Missing required field: scope",
                    );
                };
                let Some(keys) = scopes.get(&scope) else {
                    return missing(&scope);
                };
                if keys.is_empty() {
                    return ResponseTemplate::new(200).set_body_json(json!({}));
                }
                let secrets: Vec<Value> = keys
                    .keys()
                    .map(|k| json!({"key": k, "last_updated_timestamp": 1_765_000_000_000_u64}))
                    .collect();
                ResponseTemplate::new(200).set_body_json(json!({"secrets": secrets}))
            }
            ("POST", p @ ("/api/2.0/secrets/put" | "/api/2.0/secrets/delete")) => {
                let Some(b) = json_body(req).filter(Value::is_object) else {
                    return error(
                        400,
                        "MALFORMED_REQUEST",
                        "Invalid JSON given in the body of the request",
                    );
                };
                let (Some(scope), Some(key)) = (text(&b, "scope"), text(&b, "key")) else {
                    return error(400, "INVALID_PARAMETER_VALUE", "scope and key are required");
                };
                let Some(keys) = scopes.get_mut(scope) else {
                    return missing(scope);
                };
                if p.ends_with("/delete") {
                    return match keys.remove(key) {
                        Some(_) => ResponseTemplate::new(200).set_body_json(json!({})),
                        None => error(404, "RESOURCE_DOES_NOT_EXIST", "Secret does not exist"),
                    };
                }
                if !valid_key(key) {
                    return error(400, "INVALID_PARAMETER_VALUE", "Invalid secret key");
                }
                match (text(&b, "string_value"), b.get("bytes_value")) {
                    (Some(v), None) => {
                        keys.insert(key.to_owned(), v.to_owned());
                        ResponseTemplate::new(200).set_body_json(json!({}))
                    }
                    _ => error(
                        400,
                        "INVALID_PARAMETER_VALUE",
                        "Exactly one of string_value or bytes_value",
                    ),
                }
            }
            _ => error(404, "ENDPOINT_NOT_FOUND", "No API found"),
        }
    }
}

fn scope(server: &MockServer, secret_scope: &str) -> Scope {
    Scope::new()
        .field("secret_scope", secret_scope)
        .config("workspace_url", &server.uri())
}

fn p() -> HttpProvider {
    provider("databricks", "token")
}

#[tokio::test]
async fn passes_conformance_on_an_empty_scope() {
    let server = serve(Databricks::with_scope("app")).await;
    conformance(&p(), &scope(&server, "app")).await;
}

#[tokio::test]
async fn writes_string_values_into_its_own_secret_scope() {
    let fake = Databricks::with_scope("app");
    fake.0.lock().unwrap().insert(
        "ops".into(),
        BTreeMap::from([("db.password".into(), "theirs".into())]),
    );
    let server = serve(fake.clone()).await;
    let s = scope(&server, "app");
    p().put(
        &s,
        vec![Item::new(
            RemoteKey::named("db.password"),
            SecretBytes::new(b"ours".to_vec()),
        )],
    )
    .await
    .unwrap();
    assert_eq!(fake.value("app", "db.password").as_deref(), Some("ours"));
    assert_eq!(fake.value("ops", "db.password").as_deref(), Some("theirs"));
    let listed = p().list(&s).await.unwrap();
    assert_eq!(
        listed.iter().map(|k| k.name.as_str()).collect::<Vec<_>>(),
        ["db.password"]
    );
    assert_eq!(err(p().get(&s, &listed).await), ProviderError::Unsupported);
}

#[tokio::test]
async fn a_missing_secret_scope_is_not_found_and_a_refused_token_is_auth() {
    let server = serve(Databricks::with_scope("app")).await;
    assert_eq!(
        p().list(&scope(&server, "gone")).await.unwrap_err(),
        ProviderError::NotFound
    );
    let bad = provider_with("databricks", "token", "wrong");
    assert_eq!(
        bad.list(&scope(&server, "app")).await.unwrap_err(),
        ProviderError::Auth
    );
}
