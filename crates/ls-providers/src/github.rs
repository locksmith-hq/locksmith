//! GitHub Actions secrets (https://docs.github.com/en/rest/actions/secrets): a repository's, one of its
//! environments', or an organization's. A native adapter, because GitHub takes a secret only encrypted to the
//! target's public key (a libsodium sealed box), which a manifest's templates cannot do.
//!
//! The scope picks the target: `owner` alone is the organization's secrets, `owner` + `repository` a repository's,
//! and `environment` on top one of its environments'. The sign-in is a bearer token: a fine-grained or classic
//! token, or an installation token the gateway mints for the GitHub App. Values are write-only on GitHub.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::Method;
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderValue, RETRY_AFTER, USER_AGENT};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::Provider;
use crate::error::ProviderError;
use crate::manifest::{Manifest, host_allowed};
use crate::model::{AuthContext, Choice, Item, PutResult, RemoteKey, Scope};
use crate::sealed_box;

/// The API when the connection names none (GitHub Enterprise Server sets `api_url`).
pub const DEFAULT_API: &str = "https://api.github.com";
/// Largest answer read.
const MAX_BODY: usize = 4 * 1024 * 1024;
/// GitHub's largest page.
const PER_PAGE: usize = 100;
/// Pages a listing follows at most (an organization keeps at most 1,000 Actions secrets).
const MAX_PAGES: usize = 20;
/// Pages a picker reads at most.
const MAX_OPTION_PAGES: usize = 5;
/// The REST API version this adapter is written against.
const API_VERSION: &str = "2022-11-28";

/// A path segment: everything but unreserved characters is escaped, `/` included.
const SEGMENT: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.');

/// GitHub Actions secrets for one connection's token.
pub struct GithubProvider {
    manifest: Arc<Manifest>,
    client: reqwest::Client,
    token: Zeroizing<String>,
    /// The token is a GitHub App installation's (`github-app` sign-in).
    app: bool,
    allow_http: bool,
    /// When the last write left: GitHub limits content-creating requests per minute, so writes keep the manifest's
    /// `rps` apart.
    pace: Mutex<Option<Instant>>,
    /// Each target's public key, read once per run (a sync puts one secret at a time).
    keys: Mutex<HashMap<String, Arc<PublicKey>>>,
}

/// Where the secrets live.
enum Target<'a> {
    Org {
        owner: &'a str,
        visibility: &'a str,
    },
    Repo {
        owner: &'a str,
        repo: &'a str,
    },
    Env {
        owner: &'a str,
        repo: &'a str,
        env: &'a str,
    },
}

fn seg(s: &str) -> String {
    utf8_percent_encode(s, SEGMENT).to_string()
}

fn field<'a>(scope: &'a Scope, name: &str) -> Option<&'a str> {
    scope
        .fields
        .get(name)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
}

impl<'a> Target<'a> {
    fn of(scope: &'a Scope) -> Result<Self, ProviderError> {
        let owner = field(scope, "owner").ok_or(ProviderError::Invalid)?;
        Ok(
            match (field(scope, "repository"), field(scope, "environment")) {
                (None, None) => Target::Org {
                    owner,
                    visibility: field(scope, "visibility").unwrap_or("private"),
                },
                (Some(repo), None) => Target::Repo { owner, repo },
                (Some(repo), Some(env)) => Target::Env { owner, repo, env },
                // An environment belongs to a repository.
                (None, Some(_)) => return Err(ProviderError::Invalid),
            },
        )
    }

    /// The secrets collection's path.
    fn secrets(&self) -> String {
        match self {
            Target::Org { owner, .. } => format!("/orgs/{}/actions/secrets", seg(owner)),
            Target::Repo { owner, repo } => {
                format!("/repos/{}/{}/actions/secrets", seg(owner), seg(repo))
            }
            Target::Env { owner, repo, env } => format!(
                "/repos/{}/{}/environments/{}/secrets",
                seg(owner),
                seg(repo),
                seg(env)
            ),
        }
    }
}

#[derive(Deserialize)]
struct PublicKey {
    key_id: String,
    key: String,
}

impl GithubProvider {
    /// `client` should come from `ls-http` (and, in the gateway, carry its private-address guard). The connection
    /// signs in with a bearer token in its `token` field, whatever its method.
    pub fn new(
        manifest: Arc<Manifest>,
        client: reqwest::Client,
        auth: AuthContext,
    ) -> Result<Self, ProviderError> {
        if !manifest
            .auth
            .iter()
            .any(|a| a.method.as_str() == auth.method)
        {
            return Err(ProviderError::Auth);
        }
        let token = Zeroizing::new(auth.get("token").ok_or(ProviderError::Auth)?.to_owned());
        Ok(Self {
            app: auth.method == "github-app",
            manifest,
            client,
            token,
            allow_http: false,
            pace: Mutex::new(None),
            keys: Mutex::new(HashMap::new()),
        })
    }

    /// Allow plain `http` (local tests against a mock server only).
    pub fn allow_http_for_tests(mut self) -> Self {
        self.allow_http = true;
        self
    }

    fn url(&self, scope: &Scope, path: &str) -> Result<url::Url, ProviderError> {
        let base = scope
            .config
            .get("api_url")
            .map(|v| v.trim().trim_end_matches('/'))
            .filter(|v| !v.is_empty())
            .unwrap_or(DEFAULT_API);
        let url = url::Url::parse(&format!("{base}{path}")).map_err(|_| ProviderError::Invalid)?;
        let scheme_ok = url.scheme() == "https" || (self.allow_http && url.scheme() == "http");
        let host = url.host_str().ok_or(ProviderError::EgressDenied)?;
        if !scheme_ok || !url.username().is_empty() || url.password().is_some() {
            return Err(ProviderError::EgressDenied);
        }
        let config_hosts: Vec<(String, String)> = scope
            .config
            .iter()
            .filter_map(|(k, v)| {
                url::Url::parse(v)
                    .ok()
                    .and_then(|u| u.host_str().map(|h| (k.clone(), h.to_owned())))
            })
            .collect();
        if !host_allowed(&self.manifest.egress, host, &config_hosts) {
            return Err(ProviderError::EgressDenied);
        }
        Ok(url)
    }

    /// One request; answers the parsed JSON (`Null` for an empty body).
    async fn send(
        &self,
        method: Method,
        url: url::Url,
        body: Option<Value>,
    ) -> Result<Value, ProviderError> {
        if method != Method::GET {
            self.pace().await;
        }
        let mut auth = HeaderValue::from_str(&format!("Bearer {}", self.token.as_str()))
            .map_err(|_| ProviderError::Auth)?;
        auth.set_sensitive(true);
        let mut rb = self
            .client
            .request(method, url)
            .header(AUTHORIZATION, auth)
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", API_VERSION)
            .header(USER_AGENT, "locksmith");
        if let Some(b) = body {
            rb = rb.json(&b);
        }
        let mut resp = rb.send().await.map_err(|_| ProviderError::Transient)?;
        let status = resp.status();
        if !status.is_success() {
            let retry = resp
                .headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map(Duration::from_secs);
            // GitHub answers a spent rate limit with 403 and `x-ratelimit-remaining: 0`, and a secondary rate limit
            // (too many writes a minute) with 403 and `retry-after`.
            let spent = resp
                .headers()
                .get("x-ratelimit-remaining")
                .is_some_and(|v| v.as_bytes() == b"0");
            if status.as_u16() == 403 && (spent || retry.is_some()) {
                return Err(ProviderError::RateLimited { retry_after: retry });
            }
            return Err(ProviderError::from_status(status.as_u16(), retry));
        }
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|_| ProviderError::Transient)? {
            if buf.len() + chunk.len() > MAX_BODY {
                return Err(ProviderError::Invalid);
            }
            buf.extend_from_slice(&chunk);
        }
        if buf.iter().all(u8::is_ascii_whitespace) {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&buf).map_err(|_| ProviderError::Invalid)
    }

    /// The names under `items` of every page of `path` (`?per_page=100&page=N`), at most `pages` pages.
    async fn pages(
        &self,
        scope: &Scope,
        path: &str,
        items: &str,
        name: &str,
        pages: usize,
    ) -> Result<(Vec<Value>, bool), ProviderError> {
        let mut out = Vec::new();
        for page in 1..=pages {
            let mut url = self.url(scope, path)?;
            url.query_pairs_mut()
                .append_pair("per_page", &PER_PAGE.to_string())
                .append_pair("page", &page.to_string());
            let v = self.send(Method::GET, url, None).await?;
            let list = match items {
                "" => v.as_array(),
                key => v.get(key).and_then(Value::as_array),
            }
            .ok_or(ProviderError::Invalid)?;
            let n = list.len();
            out.extend(
                list.iter()
                    .filter(|x| x.get(name).and_then(Value::as_str).is_some())
                    .cloned(),
            );
            if n < PER_PAGE {
                return Ok((out, true));
            }
        }
        Ok((out, false))
    }

    async fn pace(&self) {
        let Some(rps) = self.manifest.limits.rps.filter(|r| *r > 0.0) else {
            return;
        };
        let gap = Duration::from_secs_f64(1.0 / rps);
        let mut last = self.pace.lock().await;
        if let Some(t) = *last {
            let since = t.elapsed();
            if since < gap {
                tokio::time::sleep(gap - since).await;
            }
        }
        *last = Some(Instant::now());
    }

    async fn public_key(
        &self,
        scope: &Scope,
        t: &Target<'_>,
    ) -> Result<Arc<PublicKey>, ProviderError> {
        let url = self.url(scope, &format!("{}/public-key", t.secrets()))?;
        let at = url.as_str().to_owned();
        if let Some(k) = self.keys.lock().await.get(&at) {
            return Ok(k.clone());
        }
        let key: Arc<PublicKey> = Arc::new(
            serde_json::from_value(self.send(Method::GET, url, None).await?)
                .map_err(|_| ProviderError::Invalid)?,
        );
        self.keys.lock().await.insert(at, key.clone());
        Ok(key)
    }

    /// Forgets a target's key, so the next put reads it again (GitHub may have rotated it).
    async fn forget_key(&self, scope: &Scope, t: &Target<'_>) {
        if let Ok(url) = self.url(scope, &format!("{}/public-key", t.secrets())) {
            self.keys.lock().await.remove(url.as_str());
        }
    }
}

/// The value sealed to the target's public key, base64, as GitHub takes it.
fn seal(key: &PublicKey, value: &[u8]) -> Result<String, ProviderError> {
    let raw: [u8; sealed_box::KEY_SIZE] = B64
        .decode(key.key.as_bytes())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(ProviderError::Invalid)?;
    Ok(B64.encode(sealed_box::seal(&raw, value)?))
}

#[async_trait]
impl Provider for GithubProvider {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// With a target, reads its public key: proves the token may manage its secrets. Without one (a connection no
    /// sync uses yet), reads what the sign-in belongs to. Writes nothing.
    async fn check(&self, scope: &Scope) -> Result<(), ProviderError> {
        if ["owner", "repository", "environment"]
            .iter()
            .all(|f| field(scope, f).is_none())
        {
            // An installation token has no user.
            let path = if self.app {
                "/installation/repositories?per_page=1"
            } else {
                "/user"
            };
            let url = self.url(scope, path)?;
            return self.send(Method::GET, url, None).await.map(|_| ());
        }
        let t = Target::of(scope)?;
        self.public_key(scope, &t).await.map(|_| ())
    }

    /// `repository`: the repositories the token reaches under `owner` (all it reaches when `owner` is empty).
    /// `environment`: the repository's environments.
    async fn options(&self, field_name: &str, scope: &Scope) -> Result<Vec<Choice>, ProviderError> {
        let owner = field(scope, "owner");
        let mut out: Vec<Choice> = match field_name {
            "repository" => {
                // An installation token lists the installation's repositories; a user's token, the user's.
                let (path, items) = if self.app {
                    ("/installation/repositories", "repositories")
                } else {
                    ("/user/repos", "")
                };
                self.pages(scope, path, items, "name", MAX_OPTION_PAGES)
                    .await?
                    .0
                    .into_iter()
                    .filter(|r| {
                        owner.is_none_or(|o| {
                            r.pointer("/owner/login")
                                .and_then(Value::as_str)
                                .is_some_and(|l| l.eq_ignore_ascii_case(o))
                        })
                    })
                    .filter_map(|r| {
                        let name = r.get("name")?.as_str()?.to_owned();
                        let full = r.get("full_name")?.as_str()?.to_owned();
                        Some(Choice {
                            value: name,
                            label: full,
                        })
                    })
                    .collect()
            }
            "environment" => {
                let (Some(owner), Some(repo)) = (owner, field(scope, "repository")) else {
                    return Err(ProviderError::Invalid);
                };
                let path = format!("/repos/{}/{}/environments", seg(owner), seg(repo));
                self.pages(scope, &path, "environments", "name", MAX_OPTION_PAGES)
                    .await?
                    .0
                    .into_iter()
                    .filter_map(|e| {
                        let name = e.get("name")?.as_str()?.to_owned();
                        Some(Choice {
                            value: name.clone(),
                            label: name,
                        })
                    })
                    .collect()
            }
            _ => return Err(ProviderError::Unsupported),
        };
        out.sort_by(|a, b| a.label.cmp(&b.label));
        out.truncate(crate::MAX_CHOICES);
        Ok(out)
    }

    async fn list(&self, scope: &Scope) -> Result<Vec<RemoteKey>, ProviderError> {
        let t = Target::of(scope)?;
        let (secrets, all) = self
            .pages(scope, &t.secrets(), "secrets", "name", MAX_PAGES)
            .await?;
        if !all {
            return Err(ProviderError::TooManyEntries);
        }
        Ok(secrets
            .iter()
            .filter_map(|s| s.get("name").and_then(Value::as_str))
            .map(RemoteKey::named)
            .collect())
    }

    /// GitHub never gives a secret's value back.
    async fn get(&self, _scope: &Scope, _keys: &[RemoteKey]) -> Result<Vec<Item>, ProviderError> {
        Err(ProviderError::Unsupported)
    }

    async fn put(&self, scope: &Scope, items: Vec<Item>) -> Result<Vec<PutResult>, ProviderError> {
        let t = Target::of(scope)?;
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let key = self.public_key(scope, &t).await?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let name = item.key.name.clone();
            let mut body = json!({
                "encrypted_value": seal(&key, item.value.expose())?,
                "key_id": key.key_id,
            });
            if let Target::Org { visibility, .. } = t {
                body["visibility"] = Value::from(visibility);
            }
            drop(item);
            let url = self.url(scope, &format!("{}/{}", t.secrets(), seg(&name)))?;
            if let Err(e) = self.send(Method::PUT, url, Some(body)).await {
                self.forget_key(scope, &t).await;
                return Err(e);
            }
            out.push(PutResult {
                name,
                remote_id: None,
            });
        }
        Ok(out)
    }

    async fn delete(&self, scope: &Scope, keys: &[RemoteKey]) -> Result<(), ProviderError> {
        let t = Target::of(scope)?;
        for k in keys {
            let url = self.url(scope, &format!("{}/{}", t.secrets(), seg(&k.name)))?;
            match self.send(Method::DELETE, url, None).await {
                Ok(_) | Err(ProviderError::NotFound) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}
