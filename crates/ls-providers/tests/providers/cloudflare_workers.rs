//! Cloudflare Workers script secrets
//! (https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/secrets/, and the
//! Cloudflare OpenAPI spec for `/accounts/{account_id}/workers/scripts/{script_name}/secrets`): the listing answers
//! the bindings (`name`, `type`, never the text) in the `{success, errors, messages, result}` envelope, with no
//! pagination; PUT of `{name, text, type: "secret_text"}` creates or replaces one; DELETE by name. Tokens go in
//! `Authorization: Bearer`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use ls_providers::testing::conformance;
use ls_providers::{Item, Provider, ProviderError, RemoteKey, Scope, SecretBytes};
use serde_json::{Value, json};
use wiremock::{MockServer, Request, Respond, ResponseTemplate};

use super::*;

const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";

/// (account, script, secret name).
type SecretId = (String, String, String);

/// Secret texts by (account, script, name). Only scripts in `scripts` exist.
#[derive(Clone, Default)]
pub struct Workers {
    pub secrets: Arc<Mutex<BTreeMap<SecretId, String>>>,
    pub scripts: Arc<Mutex<Vec<(String, String)>>>,
}

fn ok(result: Value) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .set_body_json(json!({"success": true, "errors": [], "messages": [], "result": result}))
}

fn fail(status: u16, code: u32, message: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({
        "success": false, "errors": [{"code": code, "message": message}], "messages": [], "result": null
    }))
}

impl Workers {
    pub fn with_script(script: &str) -> Self {
        let w = Self::default();
        w.scripts
            .lock()
            .unwrap()
            .push((ACCOUNT.into(), script.into()));
        w
    }

    pub fn text(&self, script: &str, name: &str) -> Option<String> {
        self.secrets
            .lock()
            .unwrap()
            .get(&(ACCOUNT.into(), script.into(), name.into()))
            .cloned()
    }
}

impl Respond for Workers {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        if !bearer_ok(req) {
            return fail(401, 10000, "Authentication error");
        }
        let Some(seg) = segments(req, "/client/v4/accounts") else {
            return fail(404, 7003, "Could not route to the requested path");
        };
        let (account, script, name) = match seg.as_slice() {
            [a, "workers", "scripts", s, "secrets", rest @ ..] if rest.len() <= 1 => {
                (decode(a), decode(s), rest.first().map(|n| decode(n)))
            }
            _ => return fail(404, 7003, "Could not route to the requested path"),
        };
        if !self
            .scripts
            .lock()
            .unwrap()
            .contains(&(account.clone(), script.clone()))
        {
            return fail(404, 10007, "This Worker does not exist on your account.");
        }
        let mut secrets = self.secrets.lock().unwrap();
        match (req.method.as_str(), name) {
            ("GET", None) => ok(Value::Array(
                secrets
                    .keys()
                    .filter(|(a, s, _)| *a == account && *s == script)
                    .map(|(_, _, n)| json!({"name": n, "type": "secret_text"}))
                    .collect(),
            )),
            ("PUT", None) => {
                let Some(b) = json_body(req).filter(|_| is_json(req)) else {
                    return fail(400, 10021, "Invalid request body");
                };
                match (text(&b, "name"), text(&b, "text"), text(&b, "type")) {
                    (Some(n), Some(t), Some("secret_text")) if !n.is_empty() => {
                        secrets.insert((account, script, n.to_owned()), t.to_owned());
                        ok(json!({"name": n, "type": "secret_text"}))
                    }
                    _ => fail(400, 10021, "name, text and type secret_text are required"),
                }
            }
            ("DELETE", Some(n)) => match secrets.remove(&(account, script, n)) {
                Some(_) => ok(Value::Null),
                None => fail(404, 10056, "Secret not found"),
            },
            _ => fail(405, 10405, "Method not allowed"),
        }
    }
}

fn scope(server: &MockServer, script: &str) -> Scope {
    Scope::new()
        .field("script", script)
        .config("account_id", ACCOUNT)
        .config(FAKE_URL, &server.uri())
}

fn p() -> HttpProvider {
    provider("cloudflare-workers", "token")
}

#[tokio::test]
async fn passes_conformance() {
    let server = serve(Workers::with_script("api-worker")).await;
    conformance(&p(), &scope(&server, "api-worker")).await;
}

#[tokio::test]
async fn writes_secret_text_to_its_own_script_only() {
    let fake = Workers::with_script("api-worker");
    fake.scripts
        .lock()
        .unwrap()
        .push((ACCOUNT.into(), "web-worker".into()));
    fake.secrets.lock().unwrap().insert(
        (ACCOUNT.into(), "web-worker".into(), "API_KEY".into()),
        "theirs".into(),
    );
    let server = serve(fake.clone()).await;
    let s = scope(&server, "api-worker");
    p().put(
        &s,
        vec![Item::new(
            RemoteKey::named("API_KEY"),
            SecretBytes::new(b"ours".to_vec()),
        )],
    )
    .await
    .unwrap();
    assert_eq!(fake.text("api-worker", "API_KEY").as_deref(), Some("ours"));
    assert_eq!(
        fake.text("web-worker", "API_KEY").as_deref(),
        Some("theirs")
    );
    let listed = p().list(&s).await.unwrap();
    assert_eq!(
        listed.iter().map(|k| k.name.as_str()).collect::<Vec<_>>(),
        ["API_KEY"]
    );
}

#[tokio::test]
async fn a_missing_worker_is_not_found_and_a_refused_token_is_auth() {
    let server = serve(Workers::with_script("api-worker")).await;
    assert_eq!(
        p().list(&scope(&server, "gone")).await.unwrap_err(),
        ProviderError::NotFound
    );
    let bad = provider_with("cloudflare-workers", "token", "wrong");
    assert_eq!(
        bad.list(&scope(&server, "api-worker")).await.unwrap_err(),
        ProviderError::Auth
    );
}

#[tokio::test]
async fn a_rate_limit_carries_its_retry_after() {
    let server = serve(Workers::with_script("api-worker")).await;
    fail_once(&server, 429, Some("30")).await;
    let err = p()
        .put(
            &scope(&server, "api-worker"),
            vec![Item::new(
                RemoteKey::named("K"),
                SecretBytes::new(b"v".to_vec()),
            )],
        )
        .await
        .unwrap_err();
    assert_eq!(
        err,
        ProviderError::RateLimited {
            retry_after: Some(std::time::Duration::from_secs(30))
        }
    );
}
