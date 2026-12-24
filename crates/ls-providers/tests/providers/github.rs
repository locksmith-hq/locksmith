//! GitHub Actions secrets (https://docs.github.com/en/rest/actions/secrets): `GET {collection}/public-key` answers
//! `key_id` and a base64 Curve25519 `key`; `GET {collection}?per_page&page` answers `total_count` and `secrets`
//! (`name`, `created_at`, `updated_at`, and `visibility` for an organization); `PUT {collection}/{name}` takes
//! `encrypted_value` (a libsodium sealed box of the value, base64) and `key_id` (plus `visibility` for an
//! organization) and answers 201 or 204; `DELETE {collection}/{name}` answers 204, 404 when missing. The
//! collections are `/orgs/{org}/actions/secrets`, `/repos/{owner}/{repo}/actions/secrets` and
//! `/repos/{owner}/{repo}/environments/{env}/secrets`. Every call needs `Authorization: Bearer`, refused with 401.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_providers::sealed_box;
use ls_providers::testing::conformance;
use ls_providers::{
    AuthContext, GithubProvider, Item, Provider, ProviderError, RemoteKey, Scope, SecretBytes,
    registry,
};
use serde_json::{Value, json};
use wiremock::{MockServer, Request, Respond, ResponseTemplate};
use zeroize::Zeroizing;

use super::*;

/// Entries the fake answers per page at most (GitHub's largest page).
const PAGE: usize = 100;

/// Values (opened from their sealed boxes) by (collection path, name), and what each PUT carried besides.
#[derive(Clone)]
pub struct Github {
    key: Arc<[u8; 32]>,
    pub secrets: Arc<Mutex<BTreeMap<(String, String), String>>>,
    pub visibility: Arc<Mutex<BTreeMap<String, String>>>,
    pub collections: Vec<String>,
}

const KEY_ID: &str = "568250167242549743";

impl Github {
    pub fn new(collections: &[&str]) -> Self {
        Self {
            key: Arc::new({
                let mut k = [0u8; 32];
                rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut k);
                k
            }),
            secrets: Arc::default(),
            visibility: Arc::default(),
            collections: collections.iter().map(|c| (*c).to_owned()).collect(),
        }
    }

    pub fn value(&self, collection: &str, name: &str) -> Option<String> {
        self.secrets
            .lock()
            .unwrap()
            .get(&(collection.into(), name.into()))
            .cloned()
    }

    fn split<'a>(&self, path: &'a str) -> Option<(String, Option<&'a str>)> {
        for c in &self.collections {
            if path == c {
                return Some((c.clone(), None));
            }
            if let Some(rest) = path
                .strip_prefix(c.as_str())
                .and_then(|r| r.strip_prefix('/'))
            {
                return Some((c.clone(), Some(rest)));
            }
        }
        None
    }
}

fn message(status: u16, m: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({"message": m}))
}

impl Respond for Github {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        if !bearer_ok(req) {
            return message(401, "Bad credentials");
        }
        if header(req, "x-github-api-version") != Some("2022-11-28")
            || header(req, "user-agent").is_none()
        {
            return message(400, "Missing headers");
        }
        let Some((collection, rest)) = self.split(req.url.path()) else {
            return message(404, "Not Found");
        };
        let org = collection.starts_with("/orgs/");
        match (req.method.as_str(), rest) {
            ("GET", Some("public-key")) => ResponseTemplate::new(200).set_body_json(json!({
                "key_id": KEY_ID,
                "key": B64.encode(sealed_box::public_key(&self.key)),
            })),
            ("GET", None) => {
                let per: usize = query(req, "per_page")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(30);
                let page: usize = query(req, "page").and_then(|v| v.parse().ok()).unwrap_or(1);
                if per > PAGE || page == 0 {
                    return message(422, "Invalid page");
                }
                let all: Vec<String> = self
                    .secrets
                    .lock()
                    .unwrap()
                    .keys()
                    .filter(|(c, _)| *c == collection)
                    .map(|(_, n)| n.clone())
                    .collect();
                let secrets: Vec<Value> = all
                    .iter()
                    .skip((page - 1) * per)
                    .take(per)
                    .map(|n| json!({"name": n, "created_at": "2026-12-01T00:00:00Z", "updated_at": "2026-12-01T00:00:00Z"}))
                    .collect();
                ResponseTemplate::new(200)
                    .set_body_json(json!({"total_count": all.len(), "secrets": secrets}))
            }
            ("PUT", Some(name)) => {
                let Some(body) = json_body(req).filter(|_| is_json(req)) else {
                    return message(400, "Problems parsing JSON");
                };
                if text(&body, "key_id") != Some(KEY_ID) {
                    return message(422, "Bad key_id");
                }
                let Some(sealed) = text(&body, "encrypted_value").and_then(|v| B64.decode(v).ok())
                else {
                    return message(422, "Bad encrypted_value");
                };
                let Ok(plain) = sealed_box::open(&self.key, &sealed) else {
                    return message(422, "Bad encrypted_value");
                };
                if org {
                    let Some(v) = text(&body, "visibility")
                        .filter(|v| ["all", "private", "selected"].contains(v))
                    else {
                        return message(422, "visibility is required");
                    };
                    self.visibility
                        .lock()
                        .unwrap()
                        .insert(decode(name), v.to_owned());
                }
                let prev = self.secrets.lock().unwrap().insert(
                    (collection, decode(name)),
                    String::from_utf8(plain.to_vec()).unwrap(),
                );
                ResponseTemplate::new(if prev.is_some() { 204 } else { 201 })
            }
            ("DELETE", Some(name)) => {
                match self
                    .secrets
                    .lock()
                    .unwrap()
                    .remove(&(collection, decode(name)))
                {
                    Some(_) => ResponseTemplate::new(204),
                    None => message(404, "Not Found"),
                }
            }
            _ => message(404, "Not Found"),
        }
    }
}

const REPO: &str = "/repos/acme/web/actions/secrets";
const ENV: &str = "/repos/acme/web/environments/prod%20eu/secrets";
const ORG: &str = "/orgs/acme/actions/secrets";

fn p_with(token: &str) -> GithubProvider {
    GithubProvider::new(
        registry::find("github").unwrap(),
        ls_http::builder().unwrap().build().unwrap(),
        AuthContext::new("api-key").with("token", Zeroizing::new(token.to_owned())),
    )
    .unwrap()
    .allow_http_for_tests()
}

fn p() -> GithubProvider {
    p_with(TOKEN)
}

fn at(server: &MockServer) -> Scope {
    Scope::new().config("api_url", &server.uri())
}

#[tokio::test]
async fn passes_conformance_on_a_repository_an_environment_and_an_organization() {
    let server = serve(Github::new(&[REPO, ENV, ORG])).await;
    let repo = at(&server)
        .field("owner", "acme")
        .field("repository", "web");
    conformance(&p(), &repo).await;
    conformance(&p(), &repo.clone().field("environment", "prod eu")).await;
    conformance(&p(), &at(&server).field("owner", "acme")).await;
}

#[tokio::test]
async fn seals_each_value_to_the_target_key_and_sends_no_plain_value() {
    let fake = Github::new(&[REPO, ORG]);
    let server = serve(fake.clone()).await;
    let scope = at(&server)
        .field("owner", "acme")
        .field("repository", "web");
    let out = p()
        .put(
            &scope,
            vec![Item::new(
                RemoteKey::named("API_KEY"),
                SecretBytes::new(b"plain-canary".to_vec()),
            )],
        )
        .await
        .unwrap();
    assert_eq!(out[0].name, "API_KEY");
    assert_eq!(fake.value(REPO, "API_KEY").as_deref(), Some("plain-canary"));
    for r in server.received_requests().await.unwrap() {
        assert!(!String::from_utf8_lossy(&r.body).contains("plain-canary"));
    }
    // An organization secret says which repositories see it: private ones unless the scope says all.
    let org = at(&server).field("owner", "acme");
    p().put(
        &org.clone().field("visibility", "all"),
        vec![Item::new(
            RemoteKey::named("ORG_KEY"),
            SecretBytes::new(b"v".to_vec()),
        )],
    )
    .await
    .unwrap();
    p().put(
        &org,
        vec![Item::new(
            RemoteKey::named("PRIV_KEY"),
            SecretBytes::new(b"v".to_vec()),
        )],
    )
    .await
    .unwrap();
    let vis = fake.visibility.lock().unwrap().clone();
    assert_eq!(vis.get("ORG_KEY").map(String::as_str), Some("all"));
    assert_eq!(vis.get("PRIV_KEY").map(String::as_str), Some("private"));
}

#[tokio::test]
async fn reads_the_target_key_once_and_keeps_writes_a_second_apart() {
    let fake = Github::new(&[REPO]);
    let server = serve(fake.clone()).await;
    let scope = at(&server)
        .field("owner", "acme")
        .field("repository", "web");
    let p = p();
    let started = std::time::Instant::now();
    // A sync puts one secret at a time.
    for name in ["A", "B", "C"] {
        p.put(
            &scope,
            vec![Item::new(
                RemoteKey::named(name),
                SecretBytes::new(b"v".to_vec()),
            )],
        )
        .await
        .unwrap();
    }
    assert!(started.elapsed() >= std::time::Duration::from_secs(2));
    let reqs = server.received_requests().await.unwrap();
    let key_reads = reqs
        .iter()
        .filter(|r| r.url.path().ends_with("/public-key"))
        .count();
    assert_eq!(key_reads, 1);
    assert_eq!(fake.value(REPO, "C").as_deref(), Some("v"));
}

#[tokio::test]
async fn a_secondary_rate_limit_is_rate_limited_not_a_refused_sign_in() {
    use wiremock::Mock;
    use wiremock::matchers::method;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "key_id": KEY_ID,
            "key": B64.encode([7u8; 32]),
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .respond_with(
            message(403, "You have exceeded a secondary rate limit")
                .insert_header("retry-after", "60")
                .insert_header("x-ratelimit-remaining", "4999"),
        )
        .mount(&server)
        .await;
    let scope = at(&server)
        .field("owner", "acme")
        .field("repository", "web");
    let e = err(p()
        .put(
            &scope,
            vec![Item::new(
                RemoteKey::named("A"),
                SecretBytes::new(b"v".to_vec()),
            )],
        )
        .await);
    assert_eq!(
        e,
        ProviderError::RateLimited {
            retry_after: Some(std::time::Duration::from_secs(60))
        }
    );
}

#[tokio::test]
async fn lists_every_page_and_never_reads_a_value() {
    let fake = Github::new(&[REPO]);
    for i in 0..230 {
        fake.secrets
            .lock()
            .unwrap()
            .insert((REPO.into(), format!("K{i:03}")), "v".into());
    }
    let server = serve(fake).await;
    let scope = at(&server)
        .field("owner", "acme")
        .field("repository", "web");
    assert_eq!(p().list(&scope).await.unwrap().len(), 230);
    assert_eq!(
        err(p().get(&scope, &[RemoteKey::named("K000")]).await),
        ProviderError::Unsupported
    );
}

#[tokio::test]
async fn the_check_reads_the_target_key_and_a_refused_token_is_auth() {
    let server = serve(Github::new(&[REPO])).await;
    let scope = at(&server)
        .field("owner", "acme")
        .field("repository", "web");
    p().check(&scope).await.unwrap();
    assert_eq!(
        err(p_with("wrong").check(&scope).await),
        ProviderError::Auth
    );
    // A repository the fake does not have, and an environment without its repository.
    let other = at(&server)
        .field("owner", "acme")
        .field("repository", "api");
    assert_eq!(err(p().check(&other).await), ProviderError::NotFound);
    let env_only = at(&server)
        .field("owner", "acme")
        .field("environment", "prod");
    assert_eq!(err(p().check(&env_only).await), ProviderError::Invalid);
    // Nothing was written.
    for r in server.received_requests().await.unwrap() {
        assert_eq!(r.method.as_str(), "GET");
    }
}

#[tokio::test]
async fn a_connection_without_a_target_yet_checks_the_sign_in_alone() {
    use wiremock::Mock;
    use wiremock::matchers::{header, method, path};
    let app = GithubProvider::new(
        registry::find("github").unwrap(),
        ls_http::builder().unwrap().build().unwrap(),
        AuthContext::new("github-app").with("token", Zeroizing::new(TOKEN.to_owned())),
    )
    .unwrap()
    .allow_http_for_tests();
    // An installation has no user, so each sign-in reads what it belongs to.
    for (provider, at_path) in [(p(), "/user"), (app, "/installation/repositories")] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(at_path))
            .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(401))
            .with_priority(9)
            .mount(&server)
            .await;
        provider.check(&at(&server)).await.unwrap();
        assert_eq!(
            err(p_with("wrong").check(&at(&server)).await),
            ProviderError::Auth
        );
    }
}

#[tokio::test]
async fn refuses_a_plain_http_api_url() {
    // The connection's own api_url is its egress host; a plain-http one is refused outside tests.
    let strict = GithubProvider::new(
        registry::find("github").unwrap(),
        ls_http::builder().unwrap().build().unwrap(),
        AuthContext::new("api-key").with("token", Zeroizing::new(TOKEN.to_owned())),
    )
    .unwrap();
    let plain = Scope::new()
        .field("owner", "acme")
        .field("repository", "web")
        .config("api_url", "http://ghe.example/api/v3");
    assert_eq!(err(strict.check(&plain).await), ProviderError::EgressDenied);
}

#[tokio::test]
async fn a_sign_in_without_a_token_or_with_another_method_is_refused() {
    let m = registry::find("github").unwrap();
    let client = ls_http::builder().unwrap().build().unwrap();
    assert!(GithubProvider::new(m.clone(), client.clone(), AuthContext::new("api-key")).is_err());
    assert!(
        GithubProvider::new(
            m,
            client,
            AuthContext::new("basic").with("token", Zeroizing::new(TOKEN.to_owned()))
        )
        .is_err()
    );
}

#[tokio::test]
async fn pickers_list_the_owners_repositories_and_a_repositorys_environments() {
    use wiremock::Mock;
    use wiremock::matchers::{method, path};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/user/repos"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"name": "web", "full_name": "acme/web", "owner": {"login": "acme"}},
            {"name": "dots", "full_name": "someone/dots", "owner": {"login": "someone"}},
            {"name": "api", "full_name": "acme/api", "owner": {"login": "Acme"}},
        ])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/web/environments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 2,
            "environments": [{"name": "staging"}, {"name": "production"}],
        })))
        .mount(&server)
        .await;
    let scope = at(&server).field("owner", "acme");
    let repos = p().options("repository", &scope).await.unwrap();
    assert_eq!(
        repos.iter().map(|c| c.label.as_str()).collect::<Vec<_>>(),
        ["acme/api", "acme/web"]
    );
    assert_eq!(repos[1].value, "web");
    let envs = p()
        .options("environment", &scope.field("repository", "web"))
        .await
        .unwrap();
    assert_eq!(
        envs.iter().map(|c| c.value.as_str()).collect::<Vec<_>>(),
        ["production", "staging"]
    );
}
