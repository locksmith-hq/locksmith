//! Supabase Edge Function secrets through the Management API
//! (https://supabase.com/docs/reference/api/v1-list-all-secrets, v1-bulk-create-secrets, v1-bulk-delete-secrets,
//! and https://supabase.com/docs/guides/functions/secrets): `GET /v1/projects/{ref}/secrets` answers
//! `[{name, value, updated_at}]` where `value` is a digest, not the secret; `POST` takes an array of
//! `{name, value}`, creates or replaces each and answers 201; `DELETE` takes an array of names and answers 200.
//! A name may not start with `SUPABASE_`. Tokens go in `Authorization: Bearer`.

use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Arc, Mutex};

use ls_providers::testing::conformance;
use ls_providers::{Item, Provider, ProviderError, RemoteKey, Scope, SecretBytes, registry};
use serde_json::{Value, json};
use wiremock::{MockServer, Request, Respond, ResponseTemplate};

use super::*;

const REF: &str = "abcdefghijklmnopqrst";

/// Values by project ref, then name. Only projects in the map exist.
#[derive(Clone, Default)]
pub struct Supabase(pub Arc<Mutex<BTreeMap<String, BTreeMap<String, String>>>>);

fn message(status: u16, m: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({"message": m}))
}

fn digest(v: &str) -> String {
    let mut h = DefaultHasher::new();
    v.hash(&mut h);
    format!("{:064x}", h.finish())
}

impl Supabase {
    pub fn with_project(r: &str) -> Self {
        let s = Self::default();
        s.0.lock().unwrap().insert(r.to_owned(), BTreeMap::new());
        s
    }

    pub fn value(&self, r: &str, name: &str) -> Option<String> {
        self.0.lock().unwrap().get(r)?.get(name).cloned()
    }
}

impl Respond for Supabase {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        if !bearer_ok(req) {
            return message(401, "Unauthorized");
        }
        let Some(seg) = segments(req, "/v1/projects") else {
            return message(404, "Not Found");
        };
        let [r, "secrets"] = seg.as_slice() else {
            return message(404, "Not Found");
        };
        let mut projects = self.0.lock().unwrap();
        let Some(secrets) = projects.get_mut(&decode(r)) else {
            return message(
                403,
                "Your account does not have the necessary privileges to access this endpoint",
            );
        };
        let body = json_body(req).filter(|_| is_json(req));
        match req.method.as_str() {
            "GET" => ResponseTemplate::new(200).set_body_json(
                secrets
                    .iter()
                    .map(|(n, v)| json!({"name": n, "value": digest(v), "updated_at": "2026-12-01T00:00:00Z"}))
                    .collect::<Vec<_>>(),
            ),
            "POST" => {
                let Some(Value::Array(items)) = body else { return message(400, "body must be an array") };
                let mut parsed = Vec::new();
                for i in &items {
                    let (Some(n), Some(v)) = (text(i, "name"), text(i, "value")) else {
                        return message(400, "each secret needs name and value");
                    };
                    if n.starts_with("SUPABASE_") {
                        return message(400, "Env var name cannot start with SUPABASE_");
                    }
                    parsed.push((n.to_owned(), v.to_owned()));
                }
                secrets.extend(parsed);
                ResponseTemplate::new(201)
            }
            "DELETE" => {
                let Some(Value::Array(names)) = body else { return message(400, "body must be an array") };
                if !names.iter().all(Value::is_string) {
                    return message(400, "body must be an array of names");
                }
                for n in names.iter().filter_map(Value::as_str) {
                    secrets.remove(n);
                }
                ResponseTemplate::new(200).set_body_json(json!({}))
            }
            _ => message(405, "Method Not Allowed"),
        }
    }
}

fn scope(server: &MockServer, r: &str) -> Scope {
    Scope::new()
        .field("project_ref", r)
        .config(FAKE_URL, &server.uri())
}

fn p() -> HttpProvider {
    provider("supabase", "token")
}

#[tokio::test]
async fn passes_conformance() {
    let server = serve(Supabase::with_project(REF)).await;
    conformance(&p(), &scope(&server, REF)).await;
}

#[tokio::test]
async fn writes_one_project_and_never_reads_the_digest_as_a_value() {
    let fake = Supabase::with_project(REF);
    let other = "zyxwvutsrqponmlkjihg";
    fake.0.lock().unwrap().insert(
        other.into(),
        BTreeMap::from([("API_KEY".into(), "theirs".into())]),
    );
    let server = serve(fake.clone()).await;
    let s = scope(&server, REF);
    p().put(
        &s,
        vec![Item::new(
            RemoteKey::named("API_KEY"),
            SecretBytes::new(b"ours".to_vec()),
        )],
    )
    .await
    .unwrap();
    assert_eq!(fake.value(REF, "API_KEY").as_deref(), Some("ours"));
    assert_eq!(fake.value(other, "API_KEY").as_deref(), Some("theirs"));
    let listed = p().list(&s).await.unwrap();
    assert_eq!(err(p().get(&s, &listed).await), ProviderError::Unsupported);
}

#[tokio::test]
async fn the_naming_rule_keeps_out_the_reserved_prefix_the_api_refuses() {
    let m = registry::find("supabase").unwrap();
    let rule = regex::Regex::new(m.naming.allowed.as_deref().unwrap()).unwrap();
    for ok in [
        "API_KEY",
        "S",
        "SU",
        "SUPABASE",
        "SUPABASEX",
        "SUPABAS_E",
        "SUPER_KEY",
        "_X",
        "supabase_url",
    ] {
        assert!(rule.is_match(ok), "{ok} is allowed");
    }
    for bad in [
        "SUPABASE_",
        "SUPABASE_URL",
        "SUPABASE_ANON_KEY",
        "1KEY",
        "A-B",
        "",
    ] {
        assert!(!rule.is_match(bad), "{bad} is refused");
    }
    // What the rule keeps out is what the API refuses.
    let server = serve(Supabase::with_project(REF)).await;
    let err = p()
        .put(
            &scope(&server, REF),
            vec![Item::new(
                RemoteKey::named("SUPABASE_URL"),
                SecretBytes::new(b"v".to_vec()),
            )],
        )
        .await
        .unwrap_err();
    assert_eq!(err, ProviderError::Invalid);
}

#[tokio::test]
async fn maps_a_refused_token_and_a_rate_limit() {
    let server = serve(Supabase::with_project(REF)).await;
    let bad = provider_with("supabase", "token", "wrong");
    assert_eq!(
        bad.list(&scope(&server, REF)).await.unwrap_err(),
        ProviderError::Auth
    );
    fail_once(&server, 429, Some("60")).await;
    assert_eq!(
        p().list(&scope(&server, REF)).await.unwrap_err(),
        ProviderError::RateLimited {
            retry_after: Some(std::time::Duration::from_secs(60))
        }
    );
}
