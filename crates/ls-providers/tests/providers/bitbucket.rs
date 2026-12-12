//! Bitbucket Cloud repository Pipelines variables
//! (https://developer.atlassian.com/cloud/bitbucket/rest/api-group-pipelines/): a paginated listing
//! (`values`, `pagelen`, `page`, and `next` as a full URL), create by POST, update and delete by the variable's
//! `uuid` (written in braces, which the path must percent-encode as `%7B...%7D`). A secured variable's `value` is
//! never returned. Repository access tokens go in `Authorization: Bearer`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use ls_providers::testing::conformance;
use ls_providers::{Item, Provider, ProviderError, RemoteKey, Scope, SecretBytes};
use serde_json::{Value, json};
use wiremock::{MockServer, Request, Respond, ResponseTemplate};

use super::*;

const PREFIX: &str = "/2.0/repositories";

#[derive(Clone)]
pub struct Var {
    key: String,
    value: String,
    secured: bool,
}

/// Variables by (workspace/repo, uuid). Pages hold `pagelen` entries, ordered by key.
#[derive(Clone, Default)]
pub struct Bitbucket {
    pub vars: Arc<Mutex<BTreeMap<(String, String), Var>>>,
    next_id: Arc<Mutex<u32>>,
    pub repos: Arc<Mutex<Vec<String>>>,
}

fn error(status: u16, message: &str) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .set_body_json(json!({"type": "error", "error": {"message": message}}))
}

fn shape(uuid: &str, v: &Var) -> Value {
    let mut o =
        json!({"type": "pipeline_variable", "uuid": uuid, "key": v.key, "secured": v.secured});
    if !v.secured {
        o["value"] = json!(v.value);
    }
    o
}

impl Bitbucket {
    pub fn with_repo(repo: &str) -> Self {
        let b = Self::default();
        b.repos.lock().unwrap().push(repo.to_owned());
        b
    }

    /// Put a variable directly, as if made in Bitbucket's own settings page.
    pub fn seed(&self, repo: &str, key: &str, value: &str, secured: bool) -> String {
        let uuid = self.uuid();
        self.vars.lock().unwrap().insert(
            (repo.to_owned(), uuid.clone()),
            Var {
                key: key.into(),
                value: value.into(),
                secured,
            },
        );
        uuid
    }

    fn uuid(&self) -> String {
        let mut n = self.next_id.lock().unwrap();
        *n += 1;
        format!("{{0000{:04}-aaaa-bbbb-cccc-0123456789ab}}", *n)
    }

    /// A variable's stored value and secured flag, for assertions.
    pub fn get(&self, repo: &str, key: &str) -> Option<(String, bool)> {
        self.vars
            .lock()
            .unwrap()
            .iter()
            .find(|((r, _), v)| r == repo && v.key == key)
            .map(|(_, v)| (v.value.clone(), v.secured))
    }

    fn write_body(req: &Request) -> Result<(String, String, bool), Box<ResponseTemplate>> {
        let b = json_body(req)
            .filter(|_| is_json(req))
            .ok_or_else(|| Box::new(error(400, "Bad request")))?;
        match (
            text(&b, "key"),
            text(&b, "value"),
            b.get("secured").and_then(Value::as_bool),
        ) {
            (Some(k), Some(v), Some(s)) if !k.is_empty() => Ok((k.into(), v.into(), s)),
            _ => Err(Box::new(error(400, "key, value and secured are required"))),
        }
    }
}

impl Respond for Bitbucket {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        if !bearer_ok(req) {
            return error(401, "Token is invalid or not supported for this endpoint.");
        }
        let Some(seg) = segments(req, PREFIX) else {
            return error(404, "Resource not found");
        };
        let (repo, tail) = match seg.as_slice() {
            [ws, repo, "pipelines_config", "variables", rest @ ..] if rest.len() <= 1 => (
                format!("{}/{}", decode(ws), decode(repo)),
                rest.first().copied(),
            ),
            _ => return error(404, "Resource not found"),
        };
        if !self.repos.lock().unwrap().contains(&repo) {
            return error(404, "Repository not found");
        }
        let mut vars = self.vars.lock().unwrap();
        match (req.method.as_str(), tail) {
            ("GET", None) => {
                let pagelen: usize = match query(req, "pagelen").map(|p| p.parse()) {
                    None => 10,
                    Some(Ok(n)) if (1..=100).contains(&n) => n,
                    _ => return error(400, "Invalid pagelen"),
                };
                let page: usize = query(req, "page").map_or(1, |p| p.parse().unwrap());
                let mut all: Vec<(&String, &Var)> = vars
                    .iter()
                    .filter(|((r, _), _)| *r == repo)
                    .map(|((_, u), v)| (u, v))
                    .collect();
                all.sort_by(|a, b| a.1.key.cmp(&b.1.key));
                let values: Vec<Value> = all
                    .iter()
                    .skip((page - 1) * pagelen)
                    .take(pagelen)
                    .map(|(u, v)| shape(u, v))
                    .collect();
                let mut answer =
                    json!({"page": page, "pagelen": pagelen, "size": all.len(), "values": values});
                if all.len() > page * pagelen {
                    // `next` is a full URL on the host that was called.
                    let host = header(req, "host").unwrap_or("localhost");
                    let next = format!(
                        "http://{host}{}?pagelen={pagelen}&page={}",
                        req.url.path(),
                        page + 1
                    );
                    answer["next"] = json!(next);
                }
                ResponseTemplate::new(200).set_body_json(answer)
            }
            ("POST", None) => {
                let (key, value, secured) = match Self::write_body(req) {
                    Ok(b) => b,
                    Err(e) => return *e,
                };
                if vars.iter().any(|((r, _), v)| *r == repo && v.key == key) {
                    return error(409, "A variable with the same key already exists");
                }
                drop(vars);
                let uuid = self.uuid();
                let v = Var {
                    key,
                    value,
                    secured,
                };
                let answer = shape(&uuid, &v);
                self.vars.lock().unwrap().insert((repo, uuid), v);
                ResponseTemplate::new(201).set_body_json(answer)
            }
            (m @ ("PUT" | "DELETE"), Some(raw)) => {
                // The uuid's braces must arrive percent-encoded; raw braces are not a valid path.
                if !(raw.starts_with("%7B") && raw.ends_with("%7D")) {
                    return error(404, "Variable not found");
                }
                let id = (repo, decode(raw));
                if m == "DELETE" {
                    return match vars.remove(&id) {
                        Some(_) => ResponseTemplate::new(204),
                        None => error(404, "Variable not found"),
                    };
                }
                let (key, value, secured) = match Self::write_body(req) {
                    Ok(b) => b,
                    Err(e) => return *e,
                };
                match vars.get_mut(&id) {
                    Some(v) => {
                        *v = Var {
                            key,
                            value,
                            secured,
                        };
                        ResponseTemplate::new(200).set_body_json(shape(&id.1, v))
                    }
                    None => error(404, "Variable not found"),
                }
            }
            _ => error(405, "Method not allowed"),
        }
    }
}

const REPO: &str = "acme/web";

fn scope(server: &MockServer) -> Scope {
    Scope::new()
        .field("workspace", "acme")
        .field("repo_slug", "web")
        .config(FAKE_URL, &server.uri())
}

fn p() -> HttpProvider {
    provider("bitbucket", "token")
}

#[tokio::test]
async fn passes_conformance() {
    let server = serve(Bitbucket::with_repo(REPO)).await;
    conformance(&p(), &scope(&server)).await;
}

#[tokio::test]
async fn writes_secured_variables_and_updates_by_uuid() {
    let fake = Bitbucket::with_repo(REPO);
    let server = serve(fake.clone()).await;
    let s = scope(&server);
    p().put(
        &s,
        vec![Item::new(
            RemoteKey::named("API_KEY"),
            SecretBytes::new(b"one".to_vec()),
        )],
    )
    .await
    .unwrap();
    assert_eq!(fake.get(REPO, "API_KEY"), Some(("one".into(), true)));
    let listed = p().list(&s).await.unwrap();
    let key = listed.into_iter().find(|k| k.name == "API_KEY").unwrap();
    assert!(
        key.remote_id.as_deref().is_some_and(|u| u.starts_with('{')),
        "remote id is the braced uuid"
    );
    p().put(&s, vec![Item::new(key, SecretBytes::new(b"two".to_vec()))])
        .await
        .unwrap();
    assert_eq!(fake.get(REPO, "API_KEY"), Some(("two".into(), true)));
    assert!(matches!(
        p().get(&s, &[RemoteKey::named("API_KEY")]).await,
        Err(ProviderError::Unsupported)
    ));
}

#[tokio::test]
async fn follows_next_links_across_pages() {
    let fake = Bitbucket::with_repo(REPO);
    for i in 0..230 {
        fake.seed(REPO, &format!("K{i:03}"), "v", i % 2 == 0);
    }
    let server = serve(fake).await;
    let listed = p().list(&scope(&server)).await.unwrap();
    assert_eq!(listed.len(), 230);
    assert!(listed.iter().all(|k| k.remote_id.is_some()));
}

#[tokio::test]
async fn leaves_other_repositories_alone() {
    let fake = Bitbucket::with_repo(REPO);
    fake.repos.lock().unwrap().push("acme/api".into());
    fake.seed("acme/api", "API_KEY", "theirs", true);
    let server = serve(fake.clone()).await;
    let s = scope(&server);
    assert!(p().list(&s).await.unwrap().is_empty());
    p().put(
        &s,
        vec![Item::new(
            RemoteKey::named("API_KEY"),
            SecretBytes::new(b"ours".to_vec()),
        )],
    )
    .await
    .unwrap();
    assert_eq!(
        fake.get("acme/api", "API_KEY"),
        Some(("theirs".into(), true))
    );
    assert_eq!(fake.get(REPO, "API_KEY"), Some(("ours".into(), true)));
}

#[tokio::test]
async fn a_refused_token_is_an_auth_error_and_a_missing_repo_not_found() {
    let server = serve(Bitbucket::with_repo(REPO)).await;
    let s = scope(&server);
    let bad = provider_with("bitbucket", "token", "wrong");
    assert_eq!(bad.list(&s).await.unwrap_err(), ProviderError::Auth);
    let other = Scope::new()
        .field("workspace", "acme")
        .field("repo_slug", "gone")
        .config(FAKE_URL, &server.uri());
    assert_eq!(p().list(&other).await.unwrap_err(), ProviderError::NotFound);
}
