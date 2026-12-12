//! CircleCI project environment variables (https://circleci.com/docs/api/v2/, operations `listEnvVars`,
//! `createEnvVar`, `deleteEnvVar`): the project slug `vcs/org/repo` in the path, the token in `Circle-Token`.
//! The listing answers `items` (`name`, a masked `value`: `xxxx` and the last four characters, `created-at`) and a
//! `next_page_token` sent back as `page-token`. Create is a POST of `name` and `value` (an existing name is
//! overwritten) answering 201; delete answers 200 and a `message`. Errors carry a `message`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use ls_providers::testing::conformance;
use ls_providers::{Item, Provider, ProviderError, RemoteKey, Scope, SecretBytes};
use serde_json::{Value, json};
use wiremock::{MockServer, Request, Respond, ResponseTemplate};

use super::*;

/// Entries the fake answers per page.
const PAGE: usize = 20;

/// Values by (project slug, name).
#[derive(Clone, Default)]
pub struct CircleCi {
    pub vars: Arc<Mutex<BTreeMap<(String, String), String>>>,
    pub projects: Arc<Mutex<Vec<String>>>,
}

fn message(status: u16, m: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({"message": m}))
}

fn masked(name: &str, value: &str) -> Value {
    let tail: String = value
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    json!({"name": name, "value": format!("xxxx{tail}"), "created-at": "2026-12-01T00:00:00Z"})
}

impl CircleCi {
    pub fn with_project(slug: &str) -> Self {
        let c = Self::default();
        c.projects.lock().unwrap().push(slug.to_owned());
        c
    }

    pub fn value(&self, slug: &str, name: &str) -> Option<String> {
        self.vars
            .lock()
            .unwrap()
            .get(&(slug.into(), name.into()))
            .cloned()
    }
}

impl Respond for CircleCi {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        if header(req, "circle-token") != Some(TOKEN) {
            return message(401, "You must log in first.");
        }
        let Some(seg) = segments(req, "/api/v2/project") else {
            return message(404, "Not found");
        };
        let (slug, name) = match seg.as_slice() {
            [vcs, org, repo, "envvar", rest @ ..] if rest.len() <= 1 => (
                format!("{}/{}/{}", decode(vcs), decode(org), decode(repo)),
                rest.first().map(|n| decode(n)),
            ),
            _ => return message(404, "Not found"),
        };
        if !self.projects.lock().unwrap().contains(&slug) {
            return message(404, "Project not found");
        }
        let mut vars = self.vars.lock().unwrap();
        match (req.method.as_str(), name) {
            ("GET", None) => {
                let start = match query(req, "page-token") {
                    None => 0,
                    Some(t) => match t.strip_prefix("pt-").and_then(|n| n.parse().ok()) {
                        Some(n) => n,
                        None => return message(400, "Invalid page token"),
                    },
                };
                let all: Vec<Value> = vars
                    .iter()
                    .filter(|((s, _), _)| *s == slug)
                    .map(|((_, n), v)| masked(n, v))
                    .collect();
                let next = (all.len() > start + PAGE).then(|| format!("pt-{}", start + PAGE));
                let items: Vec<Value> = all.into_iter().skip(start).take(PAGE).collect();
                ResponseTemplate::new(200)
                    .set_body_json(json!({"items": items, "next_page_token": next}))
            }
            ("POST", None) => {
                let Some(b) = json_body(req).filter(|_| is_json(req)) else {
                    return message(400, "Invalid input");
                };
                let (Some(n), Some(v)) = (text(&b, "name"), text(&b, "value")) else {
                    return message(400, "name and value are required");
                };
                vars.insert((slug, n.to_owned()), v.to_owned());
                ResponseTemplate::new(201).set_body_json(masked(n, v))
            }
            ("DELETE", Some(n)) => match vars.remove(&(slug, n)) {
                Some(_) => message(200, "Environment variable deleted."),
                None => message(404, "Environment variable not found."),
            },
            _ => message(405, "Method not allowed"),
        }
    }
}

const SLUG: &str = "gh/acme/web";

fn scope(server: &MockServer) -> Scope {
    Scope::new()
        .field("vcs", "gh")
        .field("org", "acme")
        .field("repo", "web")
        .config(FAKE_URL, &server.uri())
}

fn p() -> HttpProvider {
    provider("circleci", "token")
}

#[tokio::test]
async fn passes_conformance() {
    let server = serve(CircleCi::with_project(SLUG)).await;
    conformance(&p(), &scope(&server)).await;
}

#[tokio::test]
async fn follows_page_tokens_and_never_reads_the_masked_value() {
    let fake = CircleCi::with_project(SLUG);
    for i in 0..45 {
        fake.vars
            .lock()
            .unwrap()
            .insert((SLUG.into(), format!("K{i:02}")), "secret-value".into());
    }
    let server = serve(fake).await;
    let s = scope(&server);
    let listed = p().list(&s).await.unwrap();
    assert_eq!(listed.len(), 45);
    assert_eq!(
        err(p().get(&s, &listed[..1]).await),
        ProviderError::Unsupported
    );
}

#[tokio::test]
async fn overwrites_by_name_in_its_own_project_only() {
    let fake = CircleCi::with_project(SLUG);
    fake.projects
        .lock()
        .unwrap()
        .push("circleci/org-uuid/project-uuid".into());
    fake.vars.lock().unwrap().insert(
        ("circleci/org-uuid/project-uuid".into(), "API_KEY".into()),
        "theirs".into(),
    );
    let server = serve(fake.clone()).await;
    let s = scope(&server);
    for v in ["one", "two"] {
        p().put(
            &s,
            vec![Item::new(
                RemoteKey::named("API_KEY"),
                SecretBytes::new(v.as_bytes().to_vec()),
            )],
        )
        .await
        .unwrap();
    }
    assert_eq!(fake.value(SLUG, "API_KEY").as_deref(), Some("two"));
    assert_eq!(
        fake.value("circleci/org-uuid/project-uuid", "API_KEY")
            .as_deref(),
        Some("theirs")
    );
}

#[tokio::test]
async fn maps_refusals_and_rate_limits() {
    let server = serve(CircleCi::with_project(SLUG)).await;
    let s = scope(&server);
    assert_eq!(
        provider_with("circleci", "token", "wrong")
            .list(&s)
            .await
            .unwrap_err(),
        ProviderError::Auth
    );
    fail_once(&server, 429, Some("7")).await;
    assert_eq!(
        p().list(&s).await.unwrap_err(),
        ProviderError::RateLimited {
            retry_after: Some(std::time::Duration::from_secs(7))
        }
    );
    assert!(p().list(&s).await.is_ok(), "the next call goes through");
}
