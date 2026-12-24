//! Azure Key Vault secrets, data plane 7.6 (https://learn.microsoft.com/rest/api/keyvault/secrets/): JSON over
//! `https://<vault>.vault.azure.net` with a bearer token and `api-version` on every call.
//!
//! `GET /secrets` (`maxresults` 1..25) answers `value[].id` (the secret's URL), `managed` for one that backs a
//! certificate, and `nextLink`, a whole URL; `GET /secrets/{name}` answers `value`; `PUT /secrets/{name}` `{value}`
//! makes the secret or a new version; `DELETE /secrets/{name}` soft-deletes it. While it is deleted a `PUT` answers 409
//! with the inner code `ObjectIsDeletedButRecoverable`; `POST /deletedsecrets/{name}/recover` brings it back in the
//! background, and until that ends a `PUT` answers 409 `ObjectIsBeingRecovered`. Names are `[0-9a-zA-Z-]{1,127}`, in
//! any case the same secret. A missing secret is 404; reading a disabled one is 403 `SecretDisabled`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ls_providers::manifest::Manifest;
use ls_providers::runtime::{self, Retry, SyncNames, SyncOptions};
use ls_providers::testing::conformance;
use ls_providers::{
    AuthContext, AzureKeyVaultProvider, Item, Provider, ProviderError, RemoteKey, Scope,
    SecretBytes, registry,
};
use serde_json::{Value, json};
use wiremock::{MockServer, Request, Respond, ResponseTemplate};
use zeroize::Zeroizing;

use super::*;

#[derive(Default)]
struct Vault {
    /// Name to value; the name keeps the case it was made with.
    secrets: BTreeMap<String, String>,
    deleted: BTreeMap<String, String>,
    /// Refusals left while a recovered secret comes back, and how many more than one a recovery takes.
    slow_by: usize,
    recovering: BTreeMap<String, usize>,
    disabled: BTreeSet<String>,
    managed: BTreeSet<String>,
    /// Where `nextLink` points instead of this vault.
    next_host: Option<String>,
    writes: usize,
}

#[derive(Clone, Default)]
struct Azure(Arc<Mutex<Vault>>);

fn error(status: u16, code: &str, inner: Option<&str>) -> ResponseTemplate {
    let mut e = json!({"code": code, "message": "refused"});
    if let Some(i) = inner {
        e["innererror"] = json!({"code": i});
    }
    ResponseTemplate::new(status).set_body_json(json!({ "error": e }))
}

fn ok(v: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(v)
}

/// The stored spelling of `name`.
fn held(m: &BTreeMap<String, String>, name: &str) -> Option<String> {
    m.keys().find(|k| k.eq_ignore_ascii_case(name)).cloned()
}

impl Respond for Azure {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let mut v = self.0.lock().unwrap();
        if !bearer_ok(req) {
            return error(401, "Unauthorized", None);
        }
        if query(req, "api-version").as_deref() != Some("7.6") {
            return error(400, "BadParameter", None);
        }
        let origin = format!("http://{}", req.headers["host"].to_str().unwrap());
        let id = |n: &str| format!("{origin}/secrets/{n}");
        let path: Vec<&str> = req.url.path().trim_start_matches('/').split('/').collect();
        if let Some(name) = path.get(1)
            && (name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        {
            return error(400, "BadParameter", None);
        }
        match (req.method.as_str(), path.as_slice()) {
            ("GET", ["secrets"]) => {
                let max: usize = query(req, "maxresults").map_or(25, |m| m.parse().unwrap());
                if !(1..=25).contains(&max) {
                    return error(400, "BadParameter", None);
                }
                let from: usize = query(req, "$skiptoken").map_or(0, |t| t.parse().unwrap());
                let page: Vec<Value> = v
                    .secrets
                    .keys()
                    .skip(from)
                    .take(max)
                    .map(|n| {
                        let mut s = json!({"id": id(n), "attributes": {"enabled": !v.disabled.contains(n)}});
                        if v.managed.contains(n) {
                            s["managed"] = json!(true);
                        }
                        s
                    })
                    .collect();
                let next = (from + max < v.secrets.len()).then(|| {
                    format!(
                        "{}/secrets?api-version=7.6&maxresults={max}&$skiptoken={}",
                        v.next_host.as_deref().unwrap_or(&origin),
                        from + max
                    )
                });
                ok(json!({"value": page, "nextLink": next}))
            }
            ("GET", ["secrets", name]) => match held(&v.secrets, name) {
                Some(n) if v.disabled.contains(&n) => {
                    error(403, "Forbidden", Some("SecretDisabled"))
                }
                Some(n) => ok(json!({"id": id(&n), "value": v.secrets[&n]})),
                None => error(404, "SecretNotFound", None),
            },
            ("PUT", ["secrets", name]) => {
                let Some(value) = json_body(req)
                    .filter(|_| is_json(req))
                    .and_then(|b| text(&b, "value").map(str::to_owned))
                else {
                    return error(400, "BadParameter", None);
                };
                if held(&v.deleted, name).is_some() {
                    return error(409, "Conflict", Some("ObjectIsDeletedButRecoverable"));
                }
                if let Some(left) = v.recovering.get_mut(*name).filter(|l| **l > 0) {
                    *left -= 1;
                    return error(409, "Conflict", Some("ObjectIsBeingRecovered"));
                }
                let n = held(&v.secrets, name).unwrap_or_else(|| (*name).to_owned());
                if v.managed.contains(&n) {
                    return error(409, "Conflict", None);
                }
                v.writes += 1;
                v.secrets.insert(n.clone(), value.clone());
                ok(json!({"id": id(&n), "value": value}))
            }
            ("DELETE", ["secrets", name]) => match held(&v.secrets, name) {
                Some(n) => {
                    let value = v.secrets.remove(&n).unwrap();
                    v.deleted.insert(n.clone(), value);
                    ok(json!({"id": id(&n), "recoveryId": format!("{origin}/deletedsecrets/{n}")}))
                }
                None => error(404, "SecretNotFound", None),
            },
            ("POST", ["deletedsecrets", name, "recover"]) => match held(&v.deleted, name) {
                Some(n) => {
                    let value = v.deleted.remove(&n).unwrap();
                    v.secrets.insert(n.clone(), value);
                    let refusals = 1 + v.slow_by;
                    v.recovering.insert(n.clone(), refusals);
                    ok(json!({"id": id(&n)}))
                }
                None => error(404, "SecretNotFound", None),
            },
            _ => error(404, "NotFound", None),
        }
    }
}

/// The built-in manifest pointed at the fake: only its host changes.
fn at_fake(server: &MockServer) -> Arc<Manifest> {
    let src = registry::BUILTIN
        .iter()
        .find(|(i, _)| *i == "azure-key-vault")
        .unwrap()
        .1;
    let fake = src
        .replace(
            r#"egress = ["*.vault.azure.net"]"#,
            r#"egress = ["127.0.0.1"]"#,
        )
        .replace("https://{{scope.vault}}.vault.azure.net", &server.uri());
    let m = Manifest::parse(&fake).unwrap();
    assert_eq!(m.egress, ["127.0.0.1"]);
    assert_eq!(m.base_url.as_deref(), Some(server.uri().as_str()));
    Arc::new(m)
}

fn azure(m: Arc<Manifest>, token: &str) -> AzureKeyVaultProvider {
    AzureKeyVaultProvider::new(
        m,
        ls_http::builder().unwrap().build().unwrap(),
        AuthContext::new("oauth2").with("token", Zeroizing::new(token.into())),
    )
    .unwrap()
    .allow_http_for_tests()
}

fn scope() -> Scope {
    Scope::new().field("vault", "acme-production")
}

fn item(name: &str, value: &str) -> Item {
    Item::new(
        RemoteKey::named(name),
        SecretBytes::new(value.as_bytes().to_vec()),
    )
}

#[tokio::test]
async fn passes_conformance_and_a_deleted_secret_stays_recoverable() {
    let fake = Azure::default();
    let server = serve(fake.clone()).await;
    let p = azure(at_fake(&server), TOKEN);
    p.check(&scope()).await.unwrap();
    conformance(&p, &scope()).await;
    assert!(
        fake.0
            .lock()
            .unwrap()
            .deleted
            .contains_key("LS-CONFORMANCE-KEY")
    );
}

#[tokio::test]
async fn writing_a_deleted_name_recovers_it_first() {
    let fake = Azure::default();
    let server = serve(fake.clone()).await;
    let p = azure(at_fake(&server), TOKEN);
    fake.0
        .lock()
        .unwrap()
        .deleted
        .insert("DB-URL".into(), "old".into());
    p.put(&scope(), vec![item("DB-URL", "new")]).await.unwrap();
    let v = fake.0.lock().unwrap();
    assert_eq!(v.secrets["DB-URL"], "new");
    assert!(v.deleted.is_empty());
}

/// The vault takes longer to recover a secret than the whole run waits: the key stays this sync's, so the next run
/// writes the new value over the one that came back.
#[tokio::test]
async fn a_recovery_that_outlasts_the_run_is_finished_by_the_next_one() {
    let fake = Azure::default();
    let server = serve(fake.clone()).await;
    let p = azure(at_fake(&server), TOKEN);
    {
        let mut v = fake.0.lock().unwrap();
        v.deleted.insert("DB-URL".into(), "old".into());
        v.slow_by = 100;
    }
    let desired = [("DB_URL".to_owned(), SecretBytes::new(b"new".to_vec()))];
    let run = async |managed: BTreeSet<String>| {
        let remote = p.list(&scope()).await.unwrap();
        let plan = runtime::plan_sync(
            p.manifest(),
            &SyncOptions::default(),
            &SyncNames::default(),
            &desired,
            &remote,
            None,
            &managed,
        )
        .unwrap();
        let retry = Retry {
            attempts: 2,
            base: Duration::from_millis(1),
            ..Retry::default()
        };
        runtime::apply_sync(&p, &scope(), &plan, &desired, &managed, retry)
            .await
            .unwrap()
    };
    let first = run(BTreeSet::new()).await;
    assert_eq!(
        first.failed,
        [("DB-URL".to_owned(), ProviderError::Unfinished)]
    );
    assert_eq!(first.managed, BTreeSet::from(["DB-URL".to_owned()]));
    fake.0.lock().unwrap().recovering.clear();
    let second = run(first.managed).await;
    assert_eq!((second.updated, second.failed.len()), (1, 0));
    assert_eq!(fake.0.lock().unwrap().secrets["DB-URL"], "new");
}

#[tokio::test]
async fn lists_every_page_and_reads_neither_managed_nor_disabled_secrets() {
    let fake = Azure::default();
    let server = serve(fake.clone()).await;
    let p = azure(at_fake(&server), TOKEN);
    {
        let mut v = fake.0.lock().unwrap();
        for i in 0..60 {
            v.secrets.insert(format!("KEY-{i:02}"), format!("v{i}"));
        }
        v.managed.insert("KEY-01".into());
        v.disabled.insert("KEY-02".into());
    }
    let keys = p.list(&scope()).await.unwrap();
    // All of them are known, so a sync never overwrites one it did not see.
    assert_eq!(keys.len(), 60);
    let got = p.get(&scope(), &keys).await.unwrap();
    assert_eq!(got.len(), 58);
    assert!(
        got.iter()
            .all(|i| i.key.name != "KEY-01" && i.key.name != "KEY-02")
    );
    let refused = err(p.put(&scope(), vec![item("KEY-01", "x")]).await);
    assert_eq!(refused, ProviderError::Conflict);
}

#[tokio::test]
async fn the_token_follows_no_link_to_another_host() {
    let fake = Azure::default();
    let server = serve(fake.clone()).await;
    {
        let mut v = fake.0.lock().unwrap();
        v.next_host = Some("https://other.vault.azure.net".into());
        for i in 0..30 {
            v.secrets.insert(format!("KEY-{i}"), "v".into());
        }
    }
    let p = azure(at_fake(&server), TOKEN);
    assert_eq!(err(p.list(&scope()).await), ProviderError::EgressDenied);
}

#[tokio::test]
async fn a_connection_without_a_vault_yet_makes_no_call() {
    let server = serve(Azure::default()).await;
    let p = azure(at_fake(&server), TOKEN);
    p.check(&Scope::new()).await.unwrap();
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn refusals_are_kinds_and_a_vault_is_only_a_vault() {
    let server = serve(Azure::default()).await;
    let p = azure(at_fake(&server), "wrong");
    assert_eq!(p.check(&scope()).await, Err(ProviderError::Auth));
    // The built-in manifest, whose host is made from the vault's name.
    let real = azure(registry::find("azure-key-vault").unwrap(), TOKEN);
    for vault in [
        "evil.example/",
        "evil.example#",
        "evil.example?",
        "a@evil.example/",
    ] {
        let s = Scope::new().field("vault", vault);
        assert!(
            matches!(
                real.check(&s).await,
                Err(ProviderError::Invalid | ProviderError::EgressDenied)
            ),
            "{vault}"
        );
    }
}
