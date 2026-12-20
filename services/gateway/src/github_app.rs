//! Connecting GitHub by installing the install's GitHub App (plan easier-integrations.md, slice S4).
//!
//! The app is this gateway's setting: `LOCKSMITH_GITHUB_APP_ID`, `_SLUG`, `_CLIENT_ID`, `_CLIENT_SECRET` and
//! `_PRIVATE_KEY` (PEM), or on a self-hosted install the app an admin made from the console
//! ([`crate::github_app_setup`]). Register it with "Request user authorization (OAuth) during installation" on, the callback URL
//! `<LOCKSMITH_GATEWAY_PUBLIC_URL>/oauth/callback`, and the repository permissions Secrets and Environments (read and
//! write) plus the organization permissions Secrets (read and write) and Members (read, for the owner check).
//!
//! It rides on the OAuth broker ([`crate::oauth_broker`]): the console starts a flow for the `github` provider, the
//! start page sends the browser to `https://github.com/apps/<slug>/installations/new` with the flow's state, and GitHub
//! comes back to `/oauth/callback` with the state, a `code` and the `installation_id`. GitHub's docs say not to trust
//! that id on its own, so the code is turned into a user token, used once to list the installations that user can
//! reach (`GET /user/installations`) and to check that the user administers the installation's account (is that user,
//! or an owner of that organization: `GET /user/memberships/orgs/{org}`), and dropped. Only an installation of this
//! app whose account the user administers is kept.
//! What is sealed (as an OAuth token set is) is that installation's id and nothing else; it is no secret, but sealing
//! it ties it to the environment like any sign-in.
//!
//! A run that signs in with the app mints an installation token with the app's key ([`GithubApp::installation_token`])
//! and keeps it until ten minutes before it would expire (GitHub's last an hour).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::http::header;
use ls_proxy::github::{AppCreds, app_jwt};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

/// The provider that signs in with the app.
pub const PROVIDER: &str = "github";
/// The prefix of the app's settings.
pub const ENV_PREFIX: &str = "LOCKSMITH_GITHUB_APP";
/// Largest answer read from GitHub here.
const MAX_RESPONSE: usize = 256 * 1024;
/// Pages of `/user/installations` read at most (100 each).
const MAX_PAGES: u32 = 10;
/// An installation token is minted again this long after it was (GitHub's last an hour).
const TOKEN_KEPT: Duration = Duration::from_secs(50 * 60);

/// The install's GitHub App. No `Debug`/`Clone`: it holds the app's key and client secret.
pub struct GithubApp {
    app_id: u64,
    slug: String,
    client_id: String,
    client_secret: SecretString,
    private_key: Zeroizing<String>,
    /// `https://github.com`: the install page and the user-token URL.
    web: Url,
    /// `https://api.github.com`.
    api: Url,
    /// One slot per installation, each with its own lock, so a slow mint for one installation never holds up another.
    tokens: Mutex<HashMap<u64, Arc<Slot>>>,
}

/// An installation's kept token and when it was minted.
type Slot = Mutex<Option<(Zeroizing<String>, tokio::time::Instant)>>;

/// What is sealed for a connection that signs in with the app.
#[derive(Serialize, Deserialize)]
pub struct Installation {
    pub github_installation_id: u64,
}

impl GithubApp {
    /// The app set in the environment: `Ok(None)` when none of its settings is set, `Err` naming the first one that is
    /// missing or wrong when some are.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let var = |k: &str| format!("{ENV_PREFIX}_{k}");
        let read = |k: &str| {
            get(&var(k))
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let names = ["ID", "SLUG", "CLIENT_ID", "CLIENT_SECRET", "PRIVATE_KEY"];
        let values: Vec<Option<String>> = names.iter().map(|k| read(k)).collect();
        if values.iter().all(Option::is_none) {
            return Ok(None);
        }
        if let Some(i) = values.iter().position(Option::is_none) {
            return Err(var(names[i]));
        }
        let mut it = values.into_iter().flatten();
        let (id, slug, client_id, secret, key) = (
            it.next().unwrap_or_default(),
            it.next().unwrap_or_default(),
            it.next().unwrap_or_default(),
            it.next().unwrap_or_default(),
            Zeroizing::new(it.next().unwrap_or_default()),
        );
        let app_id = id.parse::<u64>().map_err(|_| var("ID"))?;
        let slug_ok = slug.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !slug_ok {
            return Err(var("SLUG"));
        }
        // A PEM given on one line with `\n` written out, as environment files often hold it.
        let key = Zeroizing::new(key.replace("\\n", "\n"));
        let app = Self::new(app_id, &slug, &client_id, &secret, &key);
        app_jwt(&app.creds(0), 0).map_err(|_| var("PRIVATE_KEY"))?;
        Ok(Some(app))
    }

    /// An app given directly, on github.com.
    pub fn new(
        app_id: u64,
        slug: &str,
        client_id: &str,
        client_secret: &str,
        private_key: &str,
    ) -> Self {
        Self {
            app_id,
            slug: slug.to_owned(),
            client_id: client_id.to_owned(),
            client_secret: SecretString::from(client_secret.to_owned()),
            private_key: Zeroizing::new(private_key.to_owned()),
            web: Url::parse("https://github.com").expect("static URL"),
            api: Url::parse("https://api.github.com").expect("static URL"),
            tokens: Mutex::new(HashMap::new()),
        }
    }

    /// The same app at other addresses (tests: a local fake GitHub).
    pub fn at(mut self, web: Url, api: Url) -> Self {
        self.web = web;
        self.api = api;
        self
    }

    /// Whether the app's key signs (a PEM that parses as an RSA key).
    pub fn key_works(&self) -> bool {
        app_jwt(&self.creds(0), 0).is_ok()
    }

    /// The app's URL name (`github.com/apps/<slug>`).
    pub fn slug(&self) -> &str {
        &self.slug
    }

    /// The app's page on GitHub.
    pub fn html_url(&self) -> String {
        Self::join(&self.web, &format!("/apps/{}", self.slug))
            .map(String::from)
            .unwrap_or_default()
    }

    fn creds(&self, installation_id: u64) -> AppCreds {
        AppCreds {
            app_id: self.app_id,
            installation_id,
            private_key: self.private_key.clone(),
        }
    }

    fn join(base: &Url, path: &str) -> Result<Url, &'static str> {
        Url::parse(&format!("{}{path}", base.as_str().trim_end_matches('/')))
            .map_err(|_| "not_configured")
    }

    /// Where the browser installs the app, carrying the flow's state back to the callback.
    pub fn install_url(&self, state: &str) -> Result<String, &'static str> {
        let mut url = Self::join(&self.web, &format!("/apps/{}/installations/new", self.slug))?;
        url.query_pairs_mut().append_pair("state", state);
        Ok(url.to_string())
    }

    /// The installation the user who came back with `code` installed, or `Err` with a short reason: the code is turned
    /// into a user token, which must reach `installation_id` and that installation must be this app's.
    pub async fn verify(
        &self,
        http: &reqwest::Client,
        code: &str,
        installation_id: u64,
    ) -> Result<u64, &'static str> {
        let user = self.user_token(http, code).await?;
        let auth = Zeroizing::new(format!("Bearer {}", user.as_str()));
        for page in 1..=MAX_PAGES {
            let mut url = Self::join(&self.api, "/user/installations")?;
            url.query_pairs_mut()
                .append_pair("per_page", "100")
                .append_pair("page", &page.to_string());
            let (status, body) =
                send(http.get(url).header(header::AUTHORIZATION, auth.as_str())).await?;
            match status {
                200 => {}
                401 | 403 => return Err("exchange"),
                _ => return Err("provider_error"),
            }
            let list: InstallationList =
                serde_json::from_slice(&body).map_err(|_| "provider_error")?;
            if let Some(i) = list.installations.iter().find(|i| i.id == installation_id) {
                if i.app_id != self.app_id {
                    return Err("not_this_app");
                }
                self.administers(http, &auth, &i.account).await?;
                return Ok(i.id);
            }
            if list.installations.len() < 100 {
                break;
            }
        }
        Err("not_installed")
    }

    /// The installation's token can write secrets wherever the app is installed, so only who administers its account
    /// may connect it: the account itself, or an owner of the organization. Merely reaching the installation (a member
    /// with read access to one of its repositories) is not enough.
    async fn administers(
        &self,
        http: &reqwest::Client,
        auth: &str,
        account: &Account,
    ) -> Result<(), &'static str> {
        let refused = |status: u16| match status {
            401 | 403 | 404 => "not_admin",
            _ => "provider_error",
        };
        match account.kind.as_str() {
            "User" => {
                let (status, body) = send(
                    http.get(Self::join(&self.api, "/user")?)
                        .header(header::AUTHORIZATION, auth),
                )
                .await?;
                if status != 200 {
                    return Err(refused(status));
                }
                let me: Login = serde_json::from_slice(&body).map_err(|_| "provider_error")?;
                if me.login.eq_ignore_ascii_case(&account.login) {
                    Ok(())
                } else {
                    Err("not_admin")
                }
            }
            "Organization" => {
                let url = Self::join(
                    &self.api,
                    &format!("/user/memberships/orgs/{}", utf8_segment(&account.login)),
                )?;
                let (status, body) =
                    send(http.get(url).header(header::AUTHORIZATION, auth)).await?;
                if status != 200 {
                    return Err(refused(status));
                }
                let m: Membership = serde_json::from_slice(&body).map_err(|_| "provider_error")?;
                if m.state == "active" && m.role == "admin" {
                    Ok(())
                } else {
                    Err("not_admin")
                }
            }
            _ => Err("not_admin"),
        }
    }

    async fn user_token(
        &self,
        http: &reqwest::Client,
        code: &str,
    ) -> Result<Zeroizing<String>, &'static str> {
        let url = Self::join(&self.web, "/login/oauth/access_token")?;
        let form = Zeroizing::new(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("client_id", &self.client_id)
                .append_pair("client_secret", self.client_secret.expose_secret())
                .append_pair("code", code)
                .finish(),
        );
        let (status, body) = send(
            http.post(url)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(form.as_bytes().to_vec()),
        )
        .await?;
        if status != 200 {
            return Err("exchange");
        }
        // GitHub answers a bad code with 200 and an `error`, without `access_token`.
        let t: UserToken = serde_json::from_slice(&body).map_err(|_| "exchange")?;
        t.access_token
            .filter(|t| !t.is_empty())
            .map(Zeroizing::new)
            .ok_or("exchange")
    }

    /// A token for `installation_id`, minted with the app's key, kept while it is fresh.
    pub async fn installation_token(
        &self,
        http: &reqwest::Client,
        installation_id: u64,
    ) -> Result<Zeroizing<String>, &'static str> {
        let slot = self
            .tokens
            .lock()
            .await
            .entry(installation_id)
            .or_default()
            .clone();
        // This installation's lock is held across the call so concurrent runs mint once.
        let mut kept = slot.lock().await;
        if let Some((t, at)) = kept.as_ref()
            && at.elapsed() < TOKEN_KEPT
        {
            return Ok(t.clone());
        }
        *kept = None;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let jwt = app_jwt(&self.creds(installation_id), now).map_err(|_| "not_configured")?;
        let auth = Zeroizing::new(format!("Bearer {}", jwt.as_str()));
        let url = Self::join(
            &self.api,
            &format!("/app/installations/{installation_id}/access_tokens"),
        )?;
        let (status, body) =
            send(http.post(url).header(header::AUTHORIZATION, auth.as_str())).await?;
        match status {
            201 | 200 => {}
            // The installation is gone (uninstalled) or suspended.
            401 | 403 | 404 => return Err("auth"),
            429 => return Err("rate_limited"),
            _ => return Err("transient"),
        }
        let t: InstallationToken = serde_json::from_slice(&body).map_err(|_| "invalid")?;
        if t.token.is_empty() {
            return Err("invalid");
        }
        let token = Zeroizing::new(t.token);
        *kept = Some((token.clone(), tokio::time::Instant::now()));
        Ok(token)
    }
}

/// The installation id a sealed sign-in names.
pub fn installation_of(raw: &[u8]) -> Option<u64> {
    serde_json::from_slice::<Installation>(raw)
        .ok()
        .map(|i| i.github_installation_id)
        .filter(|id| *id > 0)
}

#[derive(Deserialize)]
struct UserToken {
    #[serde(default)]
    access_token: Option<String>,
}

#[derive(Deserialize)]
struct InstallationList {
    #[serde(default)]
    installations: Vec<InstallationRow>,
}

#[derive(Deserialize)]
struct InstallationRow {
    id: u64,
    app_id: u64,
    account: Account,
}

#[derive(Deserialize)]
struct Account {
    login: String,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
struct Login {
    login: String,
}

#[derive(Deserialize)]
struct Membership {
    state: String,
    role: String,
}

/// A GitHub login as one path segment (logins are letters, digits and dashes; anything else is escaped).
fn utf8_segment(login: &str) -> String {
    login
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b == b'-' {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

#[derive(Deserialize)]
struct InstallationToken {
    token: String,
}

/// Sends with GitHub's headers and reads at most [`MAX_RESPONSE`] bytes. Any failure to reach GitHub is `transient`.
pub(crate) async fn send(
    rb: reqwest::RequestBuilder,
) -> Result<(u16, Zeroizing<Vec<u8>>), &'static str> {
    let mut resp = rb
        .header(header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header(header::USER_AGENT, "locksmith")
        .send()
        .await
        .map_err(|_| "transient")?;
    let status = resp.status().as_u16();
    let mut raw = Zeroizing::new(Vec::new());
    while let Some(chunk) = resp.chunk().await.map_err(|_| "transient")? {
        if raw.len() + chunk.len() > MAX_RESPONSE {
            return Err("invalid");
        }
        raw.extend_from_slice(&chunk);
    }
    Ok((status, raw))
}
