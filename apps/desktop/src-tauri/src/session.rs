//! The user's sign-in, and which workspace the app shows.
//!
//! Authorization code with PKCE in the system browser and a loopback redirect (RFC 8252). The sign-in service is the
//! one the Locksmith server names in its `/config.json`, so the user gives one address and nothing else.
//!
//! What stays on the computer is one refresh token in the OS keystore and what it is for ([`About`], not secret). The
//! access token lives in memory only and is renewed when it is about to end. Tokens are held in `secrecy` types, never
//! logged, never in an error, and never handed to the window: commands answer [`View`].

use crate::error::{Error, Kind, Result, err, signed_out};
use crate::http::Http;
use oauth2::basic::{BasicClient, BasicTokenResponse};
use oauth2::{
    AuthUrl, AuthorizationCode, ClientId, CsrfToken, PkceCodeChallenge, RedirectUrl, RefreshToken,
    RequestTokenError, Scope, TokenResponse, TokenUrl,
};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use url::Url;
use zeroize::Zeroizing;

const KEYSTORE_SERVICE: &str = "locksmith-desktop";
const SESSION_KEY: &str = "session";
/// Where earlier versions kept the sign-in, in two entries, and an access token. Only read to move it.
const REFRESH_KEY: &str = "refresh-token";
const ABOUT_KEY: &str = "sign-in";
const OLD_KEYS: [&str; 3] = [REFRESH_KEY, ABOUT_KEY, "access-token"];
/// The app's client at the sign-in service, unless the server's settings name another: a hosted service makes up its own
/// ids. Not secret.
const CLIENT_ID: &str = "locksmith-desktop";

fn default_client() -> String {
    CLIENT_ID.into()
}
const CALLBACK_PATH: &str = "/callback";
/// How long the user has to finish signing in in the browser.
const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(300);
/// An access token this close to its end is renewed first.
const EXPIRY_MARGIN: Duration = Duration::from_secs(30);
/// How long recording a sign-in waits for a server whose database is starting, as the console does.
const WAKE_WAIT: Duration = Duration::from_secs(90);
/// Between two tries at a server that is starting.
const RETRY_PAUSE: Duration = Duration::from_secs(1);
/// Assumed life of an access token whose issuer does not say.
const DEFAULT_LIFE: Duration = Duration::from_secs(300);

/// What the window learns. Never a token.
#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub signed_in: bool,
    /// The Locksmith server signed in to.
    pub server: Option<String>,
    /// The workspace shown (its public id); none until one is chosen.
    pub workspace: Option<String>,
}

/// What the stored sign-in is for. Not secret.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct About {
    /// The only server ever sent the access token.
    pub server: String,
    /// The address the user gave, where the server publishes its settings, when it is not `server`. Never sent the
    /// access token.
    #[serde(default)]
    pub console: Option<String>,
    pub issuer: String,
    /// The app's client at the sign-in service.
    #[serde(default = "default_client")]
    pub client_id: String,
    /// RFC 8707 resource the server asks its tokens to be for, if any.
    #[serde(default)]
    pub resource: Option<String>,
    #[serde(default)]
    pub workspace: Option<String>,
    /// The ways to sign in the server's console offers; empty when it names none. Read at each sign-in, never stored.
    #[serde(skip)]
    pub providers: Vec<String>,
}

/// Where the sign-in persists. The real one is the OS keystore; tests use one in memory.
pub trait Store: Send + Sync {
    fn save(&self, refresh: &SecretString, about: &About) -> Result<()>;
    fn save_about(&self, about: &About) -> Result<()>;
    fn load(&self) -> Result<Option<(SecretString, About)>>;
    /// Deletes everything; succeeds when nothing is stored.
    fn clear(&self) -> Result<()>;
}

/// The entries of the OS keystore, by name.
pub trait Entries: Send + Sync {
    fn read(&self, key: &str) -> Result<Option<Zeroizing<String>>>;
    fn write(&self, key: &str, value: &str) -> Result<()>;
    /// Succeeds when there is none.
    fn delete(&self, key: &str) -> Result<()>;
}

pub struct System;

fn keystore_err(_: keyring::Error) -> crate::error::Error {
    err(
        Kind::Unavailable,
        "The system's keychain did not answer. Unlock it and try again.",
    )
}

fn entry(key: &str) -> Result<keyring::Entry> {
    keyring::Entry::new(KEYSTORE_SERVICE, key).map_err(keystore_err)
}

impl Entries for System {
    fn read(&self, key: &str) -> Result<Option<Zeroizing<String>>> {
        match entry(key)?.get_password() {
            Ok(v) => Ok(Some(Zeroizing::new(v))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(keystore_err(e)),
        }
    }

    fn write(&self, key: &str, value: &str) -> Result<()> {
        entry(key)?.set_password(value).map_err(keystore_err)
    }

    fn delete(&self, key: &str) -> Result<()> {
        match entry(key)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(keystore_err(e)),
        }
    }
}

/// The whole sign-in in one entry: macOS asks the user about each entry that a new version of the app reads.
pub struct Keystore<E = System>(pub E);

#[derive(Serialize)]
struct Saved<'a> {
    refresh: &'a str,
    about: &'a About,
}

/// No `Debug`: it holds the refresh token, wiped also when the rest can't be read.
#[derive(Deserialize)]
struct Loaded {
    refresh: Zeroizing<String>,
    about: About,
}

impl<E: Entries> Keystore<E> {
    /// The sign-in as earlier versions kept it, moved into the one entry.
    fn load_old(&self) -> Result<Option<(SecretString, About)>> {
        let Some(about) = self.0.read(ABOUT_KEY)? else {
            return Ok(None);
        };
        let Ok(about) = serde_json::from_str::<About>(&about) else {
            return Ok(None);
        };
        let Some(refresh) = self.0.read(REFRESH_KEY)? else {
            return Ok(None);
        };
        let refresh = SecretString::from(refresh.as_str());
        self.save(&refresh, &about)?;
        // One that stays is never read again, and goes with the sign-in.
        for key in OLD_KEYS {
            let _ = self.0.delete(key);
        }
        Ok(Some((refresh, about)))
    }
}

impl<E: Entries> Store for Keystore<E> {
    fn save(&self, refresh: &SecretString, about: &About) -> Result<()> {
        let failed = || err(Kind::Unavailable, "Could not save the sign-in.");
        let all = Saved {
            refresh: refresh.expose_secret(),
            about,
        };
        // Large enough from the start (JSON writes a byte as six at most): one that grows leaves a copy of the token.
        let rest = serde_json::to_vec(about).map_err(|_| failed())?.len();
        let most = all.refresh.len() * 6 + rest + 64;
        let mut json = Zeroizing::new(Vec::with_capacity(most));
        serde_json::to_writer(&mut *json, &all).map_err(|_| failed())?;
        let json = std::str::from_utf8(&json).map_err(|_| failed())?;
        self.0.write(SESSION_KEY, json)
    }

    fn save_about(&self, about: &About) -> Result<()> {
        let (refresh, _) = self.load()?.ok_or_else(signed_out)?;
        self.save(&refresh, about)
    }

    fn load(&self) -> Result<Option<(SecretString, About)>> {
        let Some(all) = self.0.read(SESSION_KEY)? else {
            return self.load_old();
        };
        Ok(serde_json::from_str::<Loaded>(&all)
            .ok()
            .map(|l| (SecretString::from(l.refresh.as_str()), l.about)))
    }

    fn clear(&self) -> Result<()> {
        // Try every one even if the first fails, then report the first failure.
        let done = OLD_KEYS.map(|k| self.0.delete(k));
        self.0
            .delete(SESSION_KEY)
            .and(done.into_iter().collect::<Result<()>>())
    }
}

/// Opens the sign-in page. The real one starts the system browser.
pub trait Browser {
    fn open(&self, url: &str) -> Result<()>;
}

pub struct SystemBrowser;

impl Browser for SystemBrowser {
    fn open(&self, url: &str) -> Result<()> {
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(err(Kind::BadRequest, "That address is not a web page."));
        }
        open::that_detached(url).map_err(|_| err(Kind::Unavailable, "Could not open the browser."))
    }
}

/// The way the user chose to sign in, so the browser goes straight there. Without one the sign-in service asks.
#[derive(Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Way {
    Github,
    Google,
    Email,
    /// The company's own sign-in page, found by the user's work email.
    Sso(String),
}

/// An access token in memory, with the moment it is renewed.
struct Access {
    token: SecretString,
    renew_at: Instant,
}

#[derive(Default)]
struct Held {
    access: Option<Access>,
    /// The stored sign-in, read from the keystore once. `None`: not read yet; `Some(None)`: nobody is signed in.
    about: Option<Option<About>>,
}

/// A request's way to the server: where, which workspace, and the token to send.
pub struct Pass {
    pub server: String,
    /// Where `/config.json` is. Never send it the token.
    pub console: String,
    pub workspace: Option<String>,
    pub token: SecretString,
}

impl Pass {
    /// The token as the server takes it. Locksmith's cloud signs each request on its way to the API, which takes the
    /// `Authorization` header, so the token travels in a second one as well.
    pub fn headers(&self) -> Result<HeaderMap> {
        let bearer = Zeroizing::new(format!("Bearer {}", self.token.expose_secret()));
        let mut value = HeaderValue::from_str(&bearer).map_err(|_| no_issuer())?;
        value.set_sensitive(true);
        Ok(HeaderMap::from_iter([
            (AUTHORIZATION, value.clone()),
            (HeaderName::from_static("x-locksmith-authorization"), value),
        ]))
    }
}

/// The one sign-in of this app. The lock is held through a renewal: an issuer may accept a refresh token once and end
/// the sign-in when it sees it again.
pub struct Session {
    store: Box<dyn Store>,
    held: Mutex<Held>,
    /// Which sign-in counts. A newer one or a cancel moves it on, and the older one stops.
    attempt: AtomicU64,
}

impl Session {
    pub fn new(store: impl Store + 'static) -> Self {
        Self {
            store: Box::new(store),
            held: Mutex::default(),
            attempt: AtomicU64::new(0),
        }
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn about(&self, held: &mut Held) -> Result<Option<About>> {
        if held.about.is_none() {
            held.about = Some(self.store.load()?.map(|(_, a)| a));
        }
        Ok(held.about.clone().flatten())
    }

    pub fn view(&self) -> Result<View> {
        let about = self.about(&mut self.held())?;
        Ok(View {
            signed_in: about.is_some(),
            server: about.as_ref().map(|a| a.server.clone()),
            workspace: about.and_then(|a| a.workspace),
        })
    }

    /// Where the console is, and the workspace shown. Never send this address the token.
    pub fn console(&self) -> Result<(String, Option<String>)> {
        let about = self.about(&mut self.held())?.ok_or_else(signed_out)?;
        Ok((about.console.unwrap_or(about.server), about.workspace))
    }

    pub fn choose_workspace(&self, id: &str) -> Result<View> {
        let ok = id.len() <= 64
            && id.starts_with("org_")
            && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !ok {
            return Err(err(Kind::BadRequest, "That is not a workspace."));
        }
        {
            let mut held = self.held();
            let mut about = self.about(&mut held)?.ok_or_else(signed_out)?;
            about.workspace = Some(id.to_owned());
            self.store.save_about(&about)?;
            held.about = Some(Some(about));
        }
        self.view()
    }

    /// Signs in to the server at `address`. Blocks until the user finishes in the browser or it times out.
    pub fn sign_in(&self, address: &str, way: Option<&Way>, browser: &dyn Browser) -> Result<View> {
        self.sign_in_within(address, way, browser, SIGN_IN_TIMEOUT)
    }

    /// Stops the sign-in that waits for the browser. What the browser still sends is not used.
    pub fn cancel_sign_in(&self) {
        self.attempt.fetch_add(1, Ordering::SeqCst);
    }

    fn sign_in_within(
        &self,
        address: &str,
        way: Option<&Way>,
        browser: &dyn Browser,
        timeout: Duration,
    ) -> Result<View> {
        let mine = self.attempt.fetch_add(1, Ordering::SeqCst) + 1;
        let stopped = || self.attempt.load(Ordering::SeqCst) != mine;
        let http = Http::new()?;
        let mut about = settings(&http, address)?;
        way.map_or(Ok(()), |w| offered(&about.providers, w))?;
        let hints = way.map_or(Ok(Vec::new()), |w| {
            hints(&Http::api()?, &about, w, &stopped)
        })?;
        let found = discover(&http, &about.issuer)?;
        // The lock is not held while the user is in the browser: the window still asks for the session.
        let answer = authorize(&http, &found, &about, &hints, browser, timeout, &stopped)?;
        let refresh = answer.refresh_token().ok_or_else(|| {
            err(
                Kind::Unavailable,
                "The sign-in service did not let the app stay signed in.",
            )
        })?;
        record(&about, &answer, &stopped)?;
        let mut held = self.held();
        if stopped() {
            return Err(cancelled());
        }
        // Signing in again to the same server keeps the workspace.
        if let Ok(Some(old)) = self.about(&mut held)
            && old.server == about.server
        {
            about.workspace = old.workspace;
        }
        self.store
            .save(&SecretString::from(refresh.secret().clone()), &about)?;
        held.access = Some(access(&answer));
        held.about = Some(Some(about));
        drop(held);
        self.view()
    }

    /// The server, workspace and a working access token, renewed when needed. `fresh` renews it in any case: the
    /// server refused the one it was sent.
    pub fn pass(&self, fresh: bool) -> Result<Pass> {
        let mut held = self.held();
        let about = self.about(&mut held)?.ok_or_else(signed_out)?;
        if fresh {
            held.access = None;
        }
        let token = match &held.access {
            Some(a) if Instant::now() < a.renew_at => a.token.clone(),
            _ => {
                let new = self.renew(&mut held)?;
                let token = new.token.clone();
                held.access = Some(new);
                token
            }
        };
        Ok(pass_of(about, token))
    }

    fn renew(&self, held: &mut Held) -> Result<Access> {
        let Some((refresh, about)) = self.store.load()? else {
            *held = Held::default();
            return Err(signed_out());
        };
        let http = Http::new()?;
        let found = discover(&http, &about.issuer)?;
        let client =
            BasicClient::new(ClientId::new(about.client_id.clone())).set_token_uri(found.token);
        let refresh = RefreshToken::new(refresh.expose_secret().to_owned());
        let mut req = client.exchange_refresh_token(&refresh);
        if let Some(r) = &about.resource {
            req = req.add_extra_param("resource", r);
        }
        let answer = match req.request(&http) {
            Ok(a) => a,
            // The issuer ended the sign-in. Any other refusal may pass, so the sign-in is kept.
            Err(RequestTokenError::ServerResponse(r)) if r.error().as_ref() == "invalid_grant" => {
                self.store.clear()?;
                *held = Held::default();
                return Err(signed_out());
            }
            Err(_) => return Err(no_issuer()),
        };
        // An issuer that does not rotate refresh tokens answers without one: the old one stays good.
        if let Some(r) = answer.refresh_token() {
            self.store
                .save(&SecretString::from(r.secret().clone()), &about)?;
        }
        Ok(access(&answer))
    }

    /// Forgets the sign-in at once, then ends it at the issuer and the server as far as they can be reached.
    pub fn sign_out(&self) -> Result<View> {
        let mut held = self.held();
        let stored = self.store.load().ok().flatten();
        let live = held.access.take().filter(|a| Instant::now() < a.renew_at);
        self.store.clear()?;
        *held = Held::default();
        drop(held);
        // The user is signed out already: the rest can take as long as a sleeping server needs.
        if let Some((refresh, about)) = stored {
            std::thread::spawn(move || end(&refresh, about, live));
        }
        self.view()
    }
}

fn pass_of(about: About, token: SecretString) -> Pass {
    Pass {
        console: about.console.unwrap_or_else(|| about.server.clone()),
        server: about.server,
        workspace: about.workspace,
        token,
    }
}

/// Tells the server about a sign-in, again while its database is starting. `None`: it did not answer.
fn tell(pass: &Pass, path: &str, stopped: &dyn Fn() -> bool) -> Option<crate::api::Answer> {
    let http = Http::api().ok()?;
    let deadline = Instant::now() + WAKE_WAIT;
    loop {
        let said = crate::api::request(&http, pass, "POST", path, Some("{}")).ok()?;
        // Only a 503 is asked again: the database was not reached, so nothing was recorded.
        if said.status != 503 || stopped() || Instant::now() >= deadline {
            return Some(said);
        }
        std::thread::sleep(RETRY_PAUSE);
    }
}

/// Records the sign-in at the server, which may let this user no further: then nobody is signed in, and the error says
/// why. A server that does not answer in time does not stop the sign-in: the window says so and tries again.
fn record(about: &About, answer: &BasicTokenResponse, stopped: &dyn Fn() -> bool) -> Result<()> {
    let pass = pass_of(about.clone(), access(answer).token);
    match tell(&pass, "/v1/auth/sign-in", stopped) {
        Some(a) if a.status == 401 => Err(err(Kind::Denied, "Sign-in was rejected. Try again.")),
        Some(a) if a.status == 403 => refused(&a.body),
        _ => Ok(()),
    }
}

/// Ends a sign-in the app has forgotten: at the issuer (RFC 7009), then at the server, which notes it and stops
/// counting its two-factor code.
fn end(refresh: &SecretString, about: About, live: Option<Access>) {
    if let Ok(http) = Http::new()
        && let Ok(found) = discover(&http, &about.issuer)
        && let Some(url) = found.revocation
    {
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", &about.client_id)
            .append_pair("token_type_hint", "refresh_token")
            .append_pair("token", refresh.expose_secret())
            .finish();
        let _ = http
            .0
            .post(url)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form)
            .send();
    }
    if let Some(access) = live {
        tell(&pass_of(about, access.token), "/v1/auth/sign-out", &|| {
            false
        });
    }
}

/// What the server's 403 to a new sign-in means. Other refusals are of a workspace, or can be undone: the window has a
/// page for them.
fn refused(body: &str) -> Result<()> {
    let problem: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    let otherwise = match problem["type"].as_str() {
        Some("urn:locksmith:problem:not-invited") => {
            "This Locksmith lets in invited users only. Ask an admin for an invite, then sign in again."
        }
        Some("urn:locksmith:problem:email-verification-required") => {
            "Verify your email address, then sign in again."
        }
        _ => return Ok(()),
    };
    let detail = problem["detail"].as_str().unwrap_or(otherwise);
    Err(err(Kind::Denied, detail))
}

fn access(answer: &BasicTokenResponse) -> Access {
    let life = answer.expires_in().unwrap_or(DEFAULT_LIFE);
    Access {
        token: SecretString::from(answer.access_token().secret().clone()),
        renew_at: Instant::now() + life.saturating_sub(EXPIRY_MARGIN),
    }
}

fn no_issuer() -> crate::error::Error {
    err(
        Kind::Unavailable,
        "Could not reach the sign-in service. Try again in a moment.",
    )
}

/// https, or http on this computer only; an address typed without a scheme gets https.
pub(crate) fn address(raw: &str) -> Result<String> {
    let raw = raw.trim();
    let full = if raw.contains("://") {
        raw.to_owned()
    } else {
        format!("https://{raw}")
    };
    ls_connector::parse_endpoint(&full).map_err(|_| {
        err(
            Kind::BadRequest,
            "Enter the address of your Locksmith, such as https://locksmith.example.com.",
        )
    })
}

/// The public settings the server at `raw` publishes for its console (`/config.json`): its sign-in service.
fn settings(http: &Http, raw: &str) -> Result<About> {
    let server = address(raw)?;
    let doc = http
        .get_json(&format!("{server}/config.json"))
        .map_err(|()| {
            err(
                Kind::Unavailable,
                format!("Could not reach Locksmith at {server}."),
            )
        })?;
    let text = |k: &str| {
        doc.as_ref()
            .and_then(|d| d.get(k))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let no = || {
        err(
            Kind::BadRequest,
            format!("{server} is not a Locksmith server."),
        )
    };
    let issuer =
        ls_connector::parse_endpoint(text("oidcIssuer").ok_or_else(no)?).map_err(|_| no())?;
    // A console served apart from its API names the API's address.
    let (server, console) = match text("apiUrl") {
        Some(u) if u != "/" => (
            ls_connector::parse_endpoint(u).map_err(|_| no())?,
            Some(server),
        ),
        _ => (server, None),
    };
    Ok(About {
        server,
        console,
        issuer,
        client_id: text("desktopClientId").map_or_else(default_client, str::to_owned),
        resource: text("oidcResource").map(str::to_owned),
        workspace: None,
        providers: text("oidcProviders")
            .map(|p| p.split(',').map(|p| p.trim().to_owned()).collect())
            .unwrap_or_default(),
    })
}

/// Refuses a way to sign in that the server's console does not offer, before the browser opens on an error page. A
/// server that names none offers all of them; single sign-on is found by the address.
fn offered(providers: &[String], way: &Way) -> Result<()> {
    let names = [
        ("github", "GitHub"),
        ("google", "Google"),
        ("email", "email"),
    ];
    let chosen = match way {
        Way::Github => names[0],
        Way::Google => names[1],
        Way::Email => names[2],
        Way::Sso(_) => return Ok(()),
    };
    let known = |id: &str| providers.iter().any(|p| p == id);
    // A list of only names this app does not know says nothing, as in the console.
    if known(chosen.0) || !names.iter().any(|(id, _)| known(id)) {
        return Ok(());
    }
    let others: Vec<_> = names
        .iter()
        .filter(|(id, _)| known(id))
        .map(|(_, name)| *name)
        .collect();
    Err(err(
        Kind::BadRequest,
        format!(
            "Signing in with {} is not available yet. Continue with {} instead.",
            chosen.1,
            others.join(" or ")
        ),
    ))
}

struct Endpoints {
    auth: AuthUrl,
    token: TokenUrl,
    revocation: Option<String>,
}

/// `<issuer>/.well-known/openid-configuration`. The document must be the issuer's own, and every endpoint https (http
/// on this computer only), as for the issuer itself.
fn discover(http: &Http, issuer: &str) -> Result<Endpoints> {
    let doc = http
        .get_json(&format!("{issuer}/.well-known/openid-configuration"))
        .ok()
        .flatten()
        .ok_or_else(no_issuer)?;
    let text = |k: &str| doc.get(k).and_then(serde_json::Value::as_str);
    if text("issuer").map(|i| i.trim_end_matches('/')) != Some(issuer) {
        return Err(no_issuer());
    }
    let endpoint = |k: &str| {
        text(k)
            .map(|u| ls_connector::parse_endpoint(u).map_err(|_| no_issuer()))
            .transpose()
    };
    let bad = |_| no_issuer();
    Ok(Endpoints {
        auth: AuthUrl::new(endpoint("authorization_endpoint")?.ok_or_else(no_issuer)?)
            .map_err(bad)?,
        token: TokenUrl::new(endpoint("token_endpoint")?.ok_or_else(no_issuer)?).map_err(bad)?,
        revocation: endpoint("revocation_endpoint")?,
    })
}

/// What tells the sign-in service which way the user chose, as the console tells it (`apps/web/src/console/auth.ts`).
fn hints(
    http: &Http,
    about: &About,
    way: &Way,
    stopped: &dyn Fn() -> bool,
) -> Result<Vec<(&'static str, String)>> {
    let cognito = about.issuer.starts_with("https://cognito-idp.");
    let name = if cognito {
        "identity_provider"
    } else {
        "kc_idp_hint"
    };
    // The hosted service signs a browser back in for an hour without asking, so after signing out the user could not
    // change to another account.
    let asks = |prompt: &str| cognito.then(|| ("prompt", prompt.to_owned()));
    Ok(match way {
        Way::Github => vec![(name, if cognito { "GitHub" } else { "github" }.into())],
        Way::Google => [(name, if cognito { "Google" } else { "google" }.into())]
            .into_iter()
            .chain(asks("select_account"))
            .collect(),
        Way::Email => asks("login").into_iter().collect(),
        Way::Sso(email) => vec![
            (name, connection(http, &about.server, email, stopped)?),
            ("login_hint", email.clone()),
        ],
    })
}

/// The single sign-on connection of the email's company.
fn connection(
    http: &Http,
    server: &str,
    email: &str,
    stopped: &dyn Fn() -> bool,
) -> Result<String> {
    let body = serde_json::json!({ "email": email }).to_string();
    // A server that is just starting can fail the first time.
    let mut tries = 0;
    let said = loop {
        if stopped() {
            return Err(cancelled());
        }
        tries += 1;
        match http.post_json(&format!("{server}/v1/sso/discover"), body.clone()) {
            Ok((500.., _)) if tries < 3 => std::thread::sleep(RETRY_PAUSE),
            said => break said.ok(),
        }
    };
    let (status, answer) = said
        .filter(|(status, _)| *status < 500 && *status != 429)
        .ok_or_else(|| {
            err(
                Kind::Unavailable,
                "Locksmith couldn't be reached. Try again.",
            )
        })?;
    answer
        .filter(|_| status == 200)
        .and_then(|a| a.get("connection")?.as_str().map(str::to_owned))
        .filter(|c| !c.is_empty())
        .ok_or_else(|| {
            err(
                Kind::BadRequest,
                "Single sign-on isn't set up for this address. Sign in another way, or ask your admin.",
            )
        })
}

/// The browser round trip, and the code exchanged for tokens.
fn authorize(
    http: &Http,
    found: &Endpoints,
    about: &About,
    hints: &[(&'static str, String)],
    browser: &dyn Browser,
    timeout: Duration,
    stopped: &dyn Fn() -> bool,
) -> Result<BasicTokenResponse> {
    let no_port = |_| err(Kind::Unavailable, "Could not open a port for the sign-in.");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(no_port)?;
    let port = listener.local_addr().map_err(no_port)?.port();
    let redirect = RedirectUrl::new(format!("http://127.0.0.1:{port}{CALLBACK_PATH}"))
        .map_err(|_| no_issuer())?;
    let client = BasicClient::new(ClientId::new(about.client_id.clone()))
        .set_auth_uri(found.auth.clone())
        .set_token_uri(found.token.clone())
        .set_redirect_uri(redirect);
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let mut req = client
        .authorize_url(CsrfToken::new_random)
        .set_pkce_challenge(challenge)
        .add_scopes(["openid", "email", "profile"].map(|s| Scope::new(s.into())));
    if let Some(r) = &about.resource {
        req = req.add_extra_param("resource", r);
    }
    for (name, value) in hints {
        req = req.add_extra_param(*name, value);
    }
    let (page, state) = req.url();
    if stopped() {
        return Err(cancelled());
    }
    browser.open(page.as_str())?;

    let code = match await_callback(&listener, timeout, stopped)? {
        // Checked before the code is used.
        Callback::Code { code, state: got } if got == *state.secret() => code,
        Callback::Code { .. } => {
            return Err(err(
                Kind::BadRequest,
                "That sign-in did not start here. Try again.",
            ));
        }
        Callback::Failed {
            why: Failure::Denied,
        } => {
            return Err(cancelled());
        }
        Callback::Failed {
            why: Failure::NotLetIn,
        } => {
            return Err(err(
                Kind::Denied,
                "Locksmith Cloud is not open to new accounts yet. If you were invited to a workspace, sign in with the \
                 email address the invite was sent to.",
            ));
        }
        Callback::Failed { .. } => {
            return Err(err(
                Kind::Unavailable,
                "The sign-in did not finish. Try again.",
            ));
        }
    };
    drop(listener);
    let mut req = client
        .exchange_code(AuthorizationCode::new(code))
        .set_pkce_verifier(verifier);
    if let Some(r) = &about.resource {
        req = req.add_extra_param("resource", r);
    }
    req.request(http).map_err(|_| no_issuer())
}

fn cancelled() -> Error {
    err(Kind::Denied, "The sign-in was cancelled.")
}

/// The redirect back to the loopback listener. No Debug: it holds the code.
enum Callback {
    Code { code: String, state: String },
    Failed { why: Failure },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// The user said no in the browser.
    Denied,
    /// The sign-in service takes no account for this address while sign-up is closed.
    NotLetIn,
    Other,
}

/// What the cloud's sign-in service answers for an address it does not let in, inside its own sentence.
const NOT_LET_IN: &str = "Sign-in is not allowed for this account";

/// `None` for anything that is not `GET /callback?...` (a favicon request, say).
fn parse_callback(request: &str) -> Option<Callback> {
    let mut parts = request.lines().next()?.split_whitespace();
    if parts.next()? != "GET" {
        return None;
    }
    let url = Url::parse(&format!("http://127.0.0.1{}", parts.next()?)).ok()?;
    if url.path() != CALLBACK_PATH {
        return None;
    }
    let get = |k: &str| {
        url.query_pairs()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.into_owned())
    };
    if let Some(e) = get("error") {
        return Some(Callback::Failed {
            why: if get("error_description").is_some_and(|d| d.contains(NOT_LET_IN)) {
                Failure::NotLetIn
            } else if e == "access_denied" {
                Failure::Denied
            } else {
                Failure::Other
            },
        });
    }
    Some(Callback::Code {
        code: get("code")?,
        state: get("state")?,
    })
}

fn respond(stream: &mut TcpStream, status: &str, text: &str) {
    let body = format!("<!doctype html><title>Locksmith</title><p>{text}</p>");
    let _ = stream.write_all(
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    );
}

/// Waits for the redirect, answering unrelated requests with 404.
fn await_callback(
    listener: &TcpListener,
    timeout: Duration,
    stopped: &dyn Fn() -> bool,
) -> Result<Callback> {
    let failed = |_| err(Kind::Unavailable, "The sign-in did not finish. Try again.");
    listener.set_nonblocking(true).map_err(failed)?;
    let deadline = Instant::now() + timeout;
    loop {
        if stopped() {
            return Err(cancelled());
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                match parse_callback(&String::from_utf8_lossy(&buf[..n])) {
                    Some(cb @ Callback::Code { .. }) => {
                        respond(
                            &mut stream,
                            "200 OK",
                            "You can close this tab and go back to Locksmith.",
                        );
                        return Ok(cb);
                    }
                    Some(cb) => {
                        respond(
                            &mut stream,
                            "400 Bad Request",
                            "The sign-in did not finish. You can close this tab.",
                        );
                        return Ok(cb);
                    }
                    None => respond(&mut stream, "404 Not Found", "Nothing here."),
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(err(
                        Kind::Unavailable,
                        "The sign-in took too long. Try again.",
                    ));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(failed(e)),
        }
    }
}

#[cfg(test)]
pub mod tests;
