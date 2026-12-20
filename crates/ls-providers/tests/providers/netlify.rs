//! Netlify environment variables (https://open-api.netlify.com/#tag/environmentVariables): a key is set on a team
//! (`account_id`, its slug) and, with `site_id`, on one site. `GET /accounts/{account_id}/env?site_id=` answers the
//! site's variables as `[{key, scopes, values: [{id, value, context}], is_secret}]`; `POST` of
//! `[{key, values: [{value, context}]}]` creates keys and refuses one that exists; `PATCH
//! /accounts/{account_id}/env/{key}?site_id=` with `{context, value}` sets that context's value of an existing key and
//! leaves the others (`all`, `production`, `deploy-preview`, `branch-deploy`, `dev`). A key created with
//! `is_secret: true` is a secret, which may not have the `post-processing` scope (Netlify's secrets controller). The
//! token goes in `Authorization: Bearer`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use ls_providers::testing::conformance;
use ls_providers::{Item, Provider, ProviderError, RemoteKey, Scope, SecretBytes};
use serde_json::{Value, json};
use wiremock::{MockServer, Request, Respond, ResponseTemplate};

use super::*;

const ACCOUNT: &str = "acme";
const SITE: &str = "site-web";
const CONTEXTS: [&str; 5] = [
    "all",
    "production",
    "deploy-preview",
    "branch-deploy",
    "dev",
];

/// One key's values, by deploy context.
type Values = BTreeMap<String, String>;

/// Values by (site, key), each by context.
#[derive(Clone, Default)]
pub struct Netlify {
    pub vars: Arc<Mutex<BTreeMap<(String, String), Values>>>,
    pub sites: Arc<Mutex<Vec<String>>>,
    /// The (site, key)s created as secrets.
    pub secrets: Arc<Mutex<BTreeSet<(String, String)>>>,
}

fn error(status: u16, message: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({ "code": status, "message": message }))
}

fn shape(key: &str, values: &BTreeMap<String, String>, secret: bool) -> Value {
    let values: Vec<Value> = values
        .iter()
        .enumerate()
        .map(|(i, (context, value))| json!({ "id": format!("v{i}"), "value": value, "context": context }))
        .collect();
    let scopes: &[&str] = if secret {
        &["builds", "functions", "runtime"]
    } else {
        &["builds", "functions", "runtime", "post-processing"]
    };
    json!({ "key": key, "scopes": scopes, "values": values, "is_secret": secret })
}

impl Netlify {
    pub fn with_site(site: &str) -> Self {
        let n = Self::default();
        n.sites.lock().unwrap().push(site.to_owned());
        n
    }

    /// Set a value directly, as if in Netlify's own settings page.
    pub fn seed(&self, site: &str, key: &str, context: &str, value: &str) {
        self.vars
            .lock()
            .unwrap()
            .entry((site.to_owned(), key.to_owned()))
            .or_default()
            .insert(context.to_owned(), value.to_owned());
    }

    /// One key's values by context, for assertions.
    pub fn get(&self, site: &str, key: &str) -> BTreeMap<String, String> {
        self.vars
            .lock()
            .unwrap()
            .get(&(site.to_owned(), key.to_owned()))
            .cloned()
            .unwrap_or_default()
    }

    /// Whether the key was created as a secret.
    pub fn is_secret(&self, site: &str, key: &str) -> bool {
        self.secrets
            .lock()
            .unwrap()
            .contains(&(site.to_owned(), key.to_owned()))
    }
}

impl Respond for Netlify {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        if !bearer_ok(req) {
            return error(401, "Access Denied: Invalid token");
        }
        let Some(seg) = segments(req, "/api/v1/accounts") else {
            return error(404, "Not Found");
        };
        let (account, key) = match seg.as_slice() {
            [account, "env"] => (*account, None),
            [account, "env", key] => (*account, Some(decode(key))),
            _ => return error(404, "Not Found"),
        };
        if account != ACCOUNT {
            return error(404, "Not Found");
        }
        let Some(site) = query(req, "site_id") else {
            return error(400, "site_id is required for site variables in this fake");
        };
        if !self.sites.lock().unwrap().contains(&site) {
            return error(404, "Site not found");
        }
        let mut vars = self.vars.lock().unwrap();
        let mut secrets = self.secrets.lock().unwrap();
        match (req.method.as_str(), key) {
            ("GET", None) => {
                let all: Vec<Value> = vars
                    .iter()
                    .filter(|((s, _), _)| *s == site)
                    .map(|((s, k), v)| shape(k, v, secrets.contains(&(s.clone(), k.clone()))))
                    .collect();
                ResponseTemplate::new(200).set_body_json(all)
            }
            ("POST", None) => {
                let Some(Value::Array(items)) = json_body(req).filter(|_| is_json(req)) else {
                    return error(422, "Body must be an array of environment variables");
                };
                let mut made = Vec::new();
                for item in items {
                    let (Some(k), Some(Value::Array(values))) =
                        (text(&item, "key"), item.get("values"))
                    else {
                        return error(422, "key and values are required");
                    };
                    if vars.contains_key(&(site.clone(), k.to_owned())) {
                        return error(400, "Environment variable already exists");
                    }
                    let secret = item.get("is_secret") == Some(&Value::Bool(true));
                    // Without scopes a key gets all of them, post-processing included, which a secret may not have.
                    let post_processing = item
                        .get("scopes")
                        .and_then(Value::as_array)
                        .is_none_or(|s| s.iter().any(|s| s == "post-processing"));
                    if secret && post_processing {
                        return error(
                            422,
                            "Secret environment variables cannot have the post-processing scope",
                        );
                    }
                    let mut by_context = BTreeMap::new();
                    for v in values {
                        match (text(v, "value"), text(v, "context")) {
                            (Some(value), Some(c)) if CONTEXTS.contains(&c) => {
                                by_context.insert(c.to_owned(), value.to_owned());
                            }
                            _ => return error(422, "values need a value and a known context"),
                        }
                    }
                    made.push(shape(k, &by_context, secret));
                    vars.insert((site.clone(), k.to_owned()), by_context);
                    if secret {
                        secrets.insert((site.clone(), k.to_owned()));
                    }
                }
                ResponseTemplate::new(201).set_body_json(made)
            }
            ("PATCH", Some(k)) => {
                let Some(b) = json_body(req).filter(|_| is_json(req)) else {
                    return error(422, "Body must be JSON");
                };
                let (Some(value), Some(c)) = (text(&b, "value"), text(&b, "context")) else {
                    return error(422, "value and context are required");
                };
                if !CONTEXTS.contains(&c) {
                    return error(422, "Unknown context");
                }
                let secret = secrets.contains(&(site.clone(), k.clone()));
                match vars.get_mut(&(site, k.clone())) {
                    Some(v) => {
                        v.insert(c.to_owned(), value.to_owned());
                        ResponseTemplate::new(201).set_body_json(shape(&k, v, secret))
                    }
                    None => error(404, "Environment variable not found"),
                }
            }
            _ => error(405, "Method Not Allowed"),
        }
    }
}

fn scope_in(server: &MockServer, site: &str, context: &str) -> Scope {
    Scope::new()
        .field("site_id", site)
        .field("context", context)
        .config("account", ACCOUNT)
        .config(FAKE_URL, &server.uri())
}

fn p() -> HttpProvider {
    provider("netlify", "token")
}

fn item(key: &str, value: &[u8]) -> Item {
    Item::new(RemoteKey::named(key), SecretBytes::new(value.to_vec()))
}

#[tokio::test]
async fn passes_conformance() {
    let server = serve(Netlify::with_site(SITE)).await;
    conformance(&p(), &scope_in(&server, SITE, "production")).await;
}

#[tokio::test]
async fn creates_a_key_then_sets_only_its_own_context() {
    let fake = Netlify::with_site(SITE);
    fake.seed(SITE, "API_KEY", "dev", "theirs");
    let server = serve(fake.clone()).await;
    let prod = scope_in(&server, SITE, "production");
    p().put(&prod, vec![item("NEW_KEY", b"one")]).await.unwrap();
    assert_eq!(
        fake.get(SITE, "NEW_KEY"),
        BTreeMap::from([("production".into(), "one".into())])
    );
    // Created as a secret, so Netlify never shows its value again.
    assert!(fake.is_secret(SITE, "NEW_KEY"));
    assert!(!fake.is_secret(SITE, "API_KEY"));
    // A key that exists is updated by key, in this context only.
    let listed = p().list(&prod).await.unwrap();
    let key = listed.into_iter().find(|k| k.name == "API_KEY").unwrap();
    assert_eq!(key.remote_id.as_deref(), Some("API_KEY"));
    p().put(
        &prod,
        vec![Item::new(key, SecretBytes::new(b"ours".to_vec()))],
    )
    .await
    .unwrap();
    assert_eq!(
        fake.get(SITE, "API_KEY"),
        BTreeMap::from([
            ("dev".into(), "theirs".into()),
            ("production".into(), "ours".into())
        ])
    );
    assert!(matches!(
        p().get(&prod, &[RemoteKey::named("API_KEY")]).await,
        Err(ProviderError::Unsupported)
    ));
}

#[tokio::test]
async fn leaves_other_sites_alone() {
    let fake = Netlify::with_site(SITE);
    fake.sites.lock().unwrap().push("site-docs".into());
    fake.seed("site-docs", "API_KEY", "all", "theirs");
    let server = serve(fake.clone()).await;
    let s = scope_in(&server, SITE, "production");
    assert!(p().list(&s).await.unwrap().is_empty());
    p().put(&s, vec![item("API_KEY", b"ours")]).await.unwrap();
    assert_eq!(
        fake.get("site-docs", "API_KEY"),
        BTreeMap::from([("all".into(), "theirs".into())])
    );
    assert_eq!(
        fake.get(SITE, "API_KEY"),
        BTreeMap::from([("production".into(), "ours".into())])
    );
}

#[tokio::test]
async fn a_refused_token_is_an_auth_error_and_a_missing_site_not_found() {
    let server = serve(Netlify::with_site(SITE)).await;
    let bad = provider_with("netlify", "token", "wrong");
    assert_eq!(
        bad.list(&scope_in(&server, SITE, "production"))
            .await
            .unwrap_err(),
        ProviderError::Auth
    );
    assert_eq!(
        p().list(&scope_in(&server, "gone", "production"))
            .await
            .unwrap_err(),
        ProviderError::NotFound
    );
}
