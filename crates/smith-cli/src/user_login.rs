//! `smith login --user` (T1 task 6.3, design decisions 4 and 5).
//!
//! The OAuth device authorization grant (RFC 8628) against the OIDC issuer: the CLI prints a
//! verification URL and a short user code, the user approves in any browser, and the CLI polls
//! the token endpoint. Every request carries PKCE (S256, RFC 7636): the bundled sign-in service's
//! `smith-cli` client requires it, and it binds the polling to this process.
//!
//! The issuer is `--issuer` (`SMITH_OIDC_ISSUER`) when given; otherwise the one the server
//! at `--control-plane-url` (`LOCKSMITH_CONTROL_PLANE_URL`) publishes for its console in
//! `/config.json`, so a self-hosted install needs nothing but its own address. The endpoints come
//! from the issuer's discovery document. The protocol is the `oauth2` crate; the tokens go
//! straight into the OS keystore (`keyring`) and are held only in `secrecy` types. An access
//! token lives minutes, so [`session`] renews it with the refresh token. Nothing here prints, logs or
//! serializes a token; errors are fixed slugs (no issuer body is echoed). The user code and the
//! verification URL are not secrets and are shown on stderr so `--json` stdout stays clean.

use std::io::Write;
use std::time::Duration;

use ls_core::ExitCode;
use oauth2::basic::{BasicClient, BasicTokenResponse};
use oauth2::{
    ClientId, DeviceAuthorizationUrl, PkceCodeChallenge, RefreshToken, Scope,
    StandardDeviceAuthorizationResponse, TokenResponse, TokenUrl,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

use crate::Fail;

const KEYSTORE_SERVICE: &str = "locksmith-cli";
const ACCESS_KEY: &str = "user-access-token";
const REFRESH_KEY: &str = "user-refresh-token";
/// What the stored tokens are for ([`About`], JSON).
const ABOUT_KEY: &str = "user-sign-in";
/// Where an older smith kept the server's address; only ever deleted now.
const OLD_SERVER_KEY: &str = "user-server";
/// An access token this close to its end (seconds) is renewed first.
const EXPIRY_MARGIN: i64 = 30;
/// Assumed life of an access token whose issuer does not say.
const DEFAULT_LIFE: Duration = Duration::from_secs(300);
/// The device-grant client of the bundled sign-in service's realm.
const DEFAULT_CLIENT_ID: &str = "smith-cli";
/// Largest settings or discovery document read.
const MAX_SETTINGS: u64 = 64 * 1024;
/// Upper bound on the whole sign-in even if the issuer allows longer.
const MAX_WAIT: Duration = Duration::from_secs(600);

fn fail(msg: &str) -> Fail {
    Fail(ExitCode::Failure, msg.to_owned())
}

fn usage(msg: &str) -> Fail {
    Fail(ExitCode::Usage, msg.to_owned())
}

/// Access and refresh token. No Debug, Display, Clone or Serialize: only `secrecy` types.
pub struct TokenSet {
    pub access: SecretString,
    pub refresh: Option<SecretString>,
    pub about: About,
}

/// What the tokens are for. Not secret.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct About {
    /// The Locksmith server the tokens are for, when the sign-in named one. Only that server is
    /// ever sent the access token.
    pub server: Option<String>,
    pub issuer: String,
    pub client_id: String,
    /// Unix time the access token stops working.
    pub expires_at: i64,
}

/// Where tokens persist. The real one is the OS keystore; tests use an in-memory store.
pub trait TokenStore {
    fn save(&self, tokens: &TokenSet) -> Result<(), Fail>;
    /// None: nobody is signed in.
    fn load(&self) -> Result<Option<TokenSet>, Fail>;
    fn clear(&self) -> Result<(), Fail>;
}

pub struct KeyringTokenStore;

fn ks_err(e: keyring::Error) -> Fail {
    // No keystore to talk to (a server, a container): say what to do, not what the platform's library said.
    if matches!(
        e,
        keyring::Error::PlatformFailure(_) | keyring::Error::NoStorageAccess(_)
    ) {
        let fix = if cfg!(target_os = "linux") {
            "Install and unlock one (such as gnome-keyring), or"
        } else {
            "Unlock it, or"
        };
        return Fail(
            ExitCode::Failure,
            format!(
                "smith keeps a user sign-in in this computer's keystore, and there is none it can use here. {fix} sign in as an agent instead: `smith login --agent`."
            ),
        );
    }
    // keyring errors describe the platform failure, never the stored value.
    Fail(
        ExitCode::Failure,
        format!("cannot use the OS keystore, where smith keeps a user sign-in: {e}"),
    )
}

fn entry(key: &str) -> Result<keyring::Entry, Fail> {
    keyring::Entry::new(KEYSTORE_SERVICE, key).map_err(ks_err)
}

fn read_entry(key: &str) -> Result<Option<String>, Fail> {
    match entry(key)?.get_password() {
        Ok(t) => Ok(Some(t)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(ks_err(e)),
    }
}

fn write_entry(key: &str, value: &str) -> Result<(), Fail> {
    entry(key)?.set_password(value).map_err(ks_err)
}

fn delete_entry(key: &str) -> Result<(), Fail> {
    match entry(key)?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(ks_err(e)),
    }
}

impl TokenStore for KeyringTokenStore {
    fn save(&self, tokens: &TokenSet) -> Result<(), Fail> {
        let about = serde_json::to_string(&tokens.about)
            .map_err(|_| fail("could not store the sign-in"))?;
        let saved = write_entry(ACCESS_KEY, tokens.access.expose_secret())
            .and_then(|()| match &tokens.refresh {
                Some(r) => write_entry(REFRESH_KEY, r.expose_secret()),
                None => delete_entry(REFRESH_KEY),
            })
            .and_then(|()| write_entry(ABOUT_KEY, &about))
            .and_then(|()| delete_entry(OLD_SERVER_KEY));
        if saved.is_err() {
            // Never leave a partial set behind.
            let _ = self.clear();
        }
        saved
    }

    fn load(&self) -> Result<Option<TokenSet>, Fail> {
        // A sign-in an older smith stored has no `about`; its token has long expired.
        let about = read_entry(ABOUT_KEY)?.and_then(|a| serde_json::from_str(&a).ok());
        let (Some(about), Some(access)) = (about, read_entry(ACCESS_KEY)?) else {
            return Ok(None);
        };
        Ok(Some(TokenSet {
            access: SecretString::from(access),
            refresh: read_entry(REFRESH_KEY)?.map(SecretString::from),
            about,
        }))
    }

    fn clear(&self) -> Result<(), Fail> {
        [ACCESS_KEY, REFRESH_KEY, ABOUT_KEY, OLD_SERVER_KEY]
            .map(delete_entry)
            .into_iter()
            .collect()
    }
}

/// The stored user sign-in with an access token that still works, renewed when it is about to
/// expire. None: nobody is signed in. Never printed.
pub fn session() -> Result<Option<TokenSet>, Fail> {
    let _one = one_at_a_time();
    fresh(&KeyringTokenStore)
}

/// Held while the stored sign-in is read and renewed: an issuer may accept a refresh token once
/// and end the sign-in when it sees it again, so two smith processes must not both send it. The
/// one that waited reads the store after this and finds the renewed token. Released on drop.
/// None: the folder is not writable, and the command goes on without it.
fn one_at_a_time() -> Option<std::fs::File> {
    let dir = ls_core::config_dir();
    ls_platform::fs::ensure_private_dir(&dir).ok()?;
    let f = ls_platform::fs::PrivateFile::new()
        .open(dir.join("user-sign-in.lock"))
        .ok()?;
    f.lock().ok()?;
    Some(f)
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn fresh(store: &dyn TokenStore) -> Result<Option<TokenSet>, Fail> {
    let Some(t) = store.load()? else {
        return Ok(None);
    };
    if now() + EXPIRY_MARGIN < t.about.expires_at {
        return Ok(Some(t));
    }
    let ended = || fail("your sign-in has ended: run smith login --user again");
    let refresh = t.refresh.ok_or_else(ended)?;
    let http = Http::new()?;
    let issuer = &t.about.issuer;
    let found = discover(&http, issuer)?;
    let resp = BasicClient::new(ClientId::new(t.about.client_id.clone()))
        .set_token_uri(found.token)
        .exchange_refresh_token(&RefreshToken::new(refresh.expose_secret().to_owned()))
        .request(&http)
        .map_err(|e| match e {
            oauth2::RequestTokenError::ServerResponse(_) => ended(),
            oauth2::RequestTokenError::Request(_) => unreachable(issuer),
            _ => unusable(issuer),
        })?;
    // An issuer that does not rotate refresh tokens answers without one: the old one stays good.
    let renewed = token_set(
        &resp,
        Some(refresh),
        t.about.server,
        t.about.issuer.clone(),
        t.about.client_id,
    );
    store.save(&renewed)?;
    Ok(Some(renewed))
}

fn token_set(
    resp: &BasicTokenResponse,
    old_refresh: Option<SecretString>,
    server: Option<String>,
    issuer: String,
    client_id: String,
) -> TokenSet {
    let life = resp.expires_in().unwrap_or(DEFAULT_LIFE).as_secs();
    TokenSet {
        access: SecretString::from(resp.access_token().secret().clone()),
        refresh: resp
            .refresh_token()
            .map(|r| SecretString::from(r.secret().clone()))
            .or(old_refresh),
        about: About {
            server,
            issuer,
            client_id,
            expires_at: now().saturating_add(i64::try_from(life).unwrap_or(i64::MAX)),
        },
    }
}

/// Forgets the stored sign-in and ends it at the issuer (RFC 7009), best effort: the tokens
/// leave this machine even when the issuer cannot be reached. False: nobody was signed in.
pub fn sign_out() -> Result<bool, Fail> {
    let _one = one_at_a_time();
    sign_out_of(&KeyringTokenStore)
}

fn sign_out_of(store: &dyn TokenStore) -> Result<bool, Fail> {
    let Some(t) = store.load()? else {
        store.clear()?; // parts an older smith left
        return Ok(false);
    };
    store.clear()?;
    if let Some(r) = &t.refresh
        && let Ok(http) = Http::new()
        && let Ok(found) = discover(&http, &t.about.issuer)
        && let Some(url) = found.revocation
    {
        let form = Zeroizing::new(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("client_id", &t.about.client_id)
                .append_pair("token_type_hint", "refresh_token")
                .append_pair("token", r.expose_secret())
                .finish(),
        );
        let _ = http
            .0
            .post(url)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(form.as_bytes().to_vec())
            .send();
    }
    Ok(true)
}

#[derive(Debug, Clone)]
pub struct Config {
    pub issuer: String,
    pub client_id: String,
    /// The Locksmith server signed in to (`--control-plane-url`), stored with the tokens.
    pub server: Option<String>,
}

/// The issuer's endpoints, from its own discovery document.
struct Endpoints {
    token: TokenUrl,
    /// None: the issuer offers no device sign-in.
    device: Option<DeviceAuthorizationUrl>,
    revocation: Option<String>,
}

fn unreachable(issuer: &str) -> Fail {
    fail(&format!("could not reach the sign-in service at {issuer}"))
}

fn unusable(issuer: &str) -> Fail {
    fail(&format!(
        "the sign-in service at {issuer} gave an answer smith could not read; check that it is the issuer address"
    ))
}

/// `<issuer>/.well-known/openid-configuration` (OpenID Connect Discovery). The document must be
/// the issuer's own, and every endpoint https (http on loopback only), as for the issuer itself.
fn discover(http: &Http, issuer: &str) -> Result<Endpoints, Fail> {
    let doc = http
        .get_json(&format!("{issuer}/.well-known/openid-configuration"))
        .map_err(|()| unreachable(issuer))?
        .ok_or_else(|| unusable(issuer))?;
    let text = |k: &str| doc.get(k).and_then(serde_json::Value::as_str);
    if text("issuer").map(|i| i.trim_end_matches('/')) != Some(issuer) {
        return Err(unusable(issuer));
    }
    let endpoint = |k: &str| {
        text(k)
            .map(|u| ls_connector::parse_endpoint(u).map_err(|_| unusable(issuer)))
            .transpose()
    };
    let bad = |_| unusable(issuer);
    Ok(Endpoints {
        token: TokenUrl::new(endpoint("token_endpoint")?.ok_or_else(|| unusable(issuer))?)
            .map_err(bad)?,
        device: endpoint("device_authorization_endpoint")?
            .map(DeviceAuthorizationUrl::new)
            .transpose()
            .map_err(bad)?,
        revocation: endpoint("revocation_endpoint")?,
    })
}

/// `oauth2` must see every status answer, with its body, to parse RFC 8628 results such as
/// `authorization_pending` and `access_denied` (a transport error would hide them and the poll
/// would loop until the timeout). This wrapper hands status responses to `oauth2` as they are.
/// Redirects are not followed on issuer endpoints (RFC 6749 section 3.2 and SSRF): `ls-http`
/// builds the client with redirects off and the shared TLS policy.
struct Http(reqwest::blocking::Client);

impl Http {
    fn new() -> Result<Self, Fail> {
        let client = ls_http::blocking_builder()
            .map_err(|_| fail("could not set up a secure connection"))?
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|_| fail("could not set up a secure connection"))?;
        Ok(Self(client))
    }

    /// A public JSON document. `Err`: no answer; `Ok(None)`: an answer that is not one.
    fn get_json(&self, url: &str) -> Result<Option<serde_json::Value>, ()> {
        use std::io::Read;
        let resp = self
            .0
            .get(url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .map_err(|_| ())?;
        if !resp.status().is_success() {
            return Ok(None);
        }
        let mut body = Vec::new();
        resp.take(MAX_SETTINGS)
            .read_to_end(&mut body)
            .map_err(|_| ())?;
        Ok(serde_json::from_slice(&body).ok())
    }
}

impl oauth2::SyncHttpClient for Http {
    type Error = oauth2::HttpClientError<reqwest::Error>;

    fn call(&self, request: oauth2::HttpRequest) -> Result<oauth2::HttpResponse, Self::Error> {
        use std::io::Read;
        let mut req = self.0.post(request.uri().to_string());
        for (name, value) in request.headers() {
            req = req.header(name.as_str(), value.as_bytes());
        }
        let response = req.body(request.body().clone()).send().map_err(Box::new)?;
        let mut builder = oauth2::http::Response::builder().status(response.status().as_u16());
        if let Some(ct) = response.headers().get(reqwest::header::CONTENT_TYPE) {
            builder = builder.header(oauth2::http::header::CONTENT_TYPE, ct.as_bytes());
        }
        let mut body = Vec::new();
        // Bounded: an issuer answer is small.
        response
            .take(1 << 20)
            .read_to_end(&mut body)
            .map_err(|e| oauth2::HttpClientError::Other(e.to_string()))?;
        builder.body(body).map_err(oauth2::HttpClientError::Http)
    }
}

/// What is shown to the user: the page and the code to type. Not secrets.
pub struct Prompt<'a> {
    pub verification_uri: &'a str,
    pub verification_uri_complete: Option<&'a str>,
    pub user_code: &'a str,
}

/// Runs the grant and stores the tokens. `sleep` is injected so tests do not wait.
pub fn sign_in(
    cfg: &Config,
    store: &dyn TokenStore,
    show: &dyn Fn(&Prompt),
    sleep: &dyn Fn(Duration),
) -> Result<(), Fail> {
    // Before anyone is sent to a browser: a sign-in that cannot be kept is worth nothing.
    store.load()?;
    let http = Http::new()?;
    let issuer = cfg.issuer.as_str();
    let found = discover(&http, issuer)?;
    let device = found.device.ok_or_else(|| {
        fail(&format!(
            "the sign-in service at {issuer} does not offer the device sign-in smith uses"
        ))
    })?;
    let client = BasicClient::new(ClientId::new(cfg.client_id.clone()))
        .set_token_uri(found.token)
        .set_device_authorization_url(device);
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let details: StandardDeviceAuthorizationResponse = client
        .exchange_device_code()
        .add_scope(Scope::new("openid".into()))
        .add_scope(Scope::new("email".into()))
        .add_scope(Scope::new("profile".into()))
        .add_extra_param("code_challenge", challenge.as_str().to_owned())
        .add_extra_param("code_challenge_method", challenge.method().as_str().to_owned())
        .request(&http)
        .map_err(|e| {
            use oauth2::RequestTokenError as E;
            match e {
                E::ServerResponse(_) => fail(&format!(
                    "the sign-in service at {issuer} refused a device sign-in for client `{}`; check --client-id",
                    cfg.client_id
                )),
                E::Request(_) => unreachable(issuer),
                _ => unusable(issuer),
            }
        })?;
    show(&Prompt {
        verification_uri: details.verification_uri().as_str(),
        verification_uri_complete: details
            .verification_uri_complete()
            .map(|u| u.secret().as_str()),
        user_code: details.user_code().secret(),
    });
    let resp = client
        .exchange_device_access_token(&details)
        .add_extra_param("code_verifier", verifier.secret().to_owned())
        .request(&http, sleep, Some(MAX_WAIT))
        .map_err(|e| {
            use oauth2::RequestTokenError as E;
            use oauth2::basic::BasicErrorResponseType as T;
            match e {
                E::ServerResponse(r) => match r.error() {
                    oauth2::DeviceCodeErrorResponseType::AccessDenied => fail("sign-in was denied"),
                    oauth2::DeviceCodeErrorResponseType::ExpiredToken => {
                        fail("the sign-in code expired; run `smith login --user` again")
                    }
                    oauth2::DeviceCodeErrorResponseType::Basic(T::InvalidClient)
                    | oauth2::DeviceCodeErrorResponseType::Basic(T::UnauthorizedClient) => {
                        fail(&format!(
                            "client `{}` at {issuer} does not allow the device sign-in",
                            cfg.client_id
                        ))
                    }
                    _ => fail(&format!(
                        "the sign-in service at {issuer} refused the sign-in"
                    )),
                },
                E::Request(_) => unreachable(issuer),
                _ => unusable(issuer),
            }
        })?;
    store.save(&token_set(
        &resp,
        None,
        cfg.server.clone(),
        cfg.issuer.clone(),
        cfg.client_id.clone(),
    ))
}

/// What the server at `control_plane` publishes for its console (`/config.json`). Public settings only; nothing is sent
/// but the request. `None`: the server has no such document.
pub fn server_settings(control_plane: &str) -> Result<Option<serde_json::Value>, Fail> {
    Http::new()?
        .get_json(&format!("{control_plane}/config.json"))
        .map_err(|()| {
            fail(&format!(
                "could not reach the Locksmith server at {control_plane}"
            ))
        })
}

/// The issuer the server at `control_plane` publishes (`oidcIssuer`).
fn issuer_from_server(control_plane: &str) -> Result<String, Fail> {
    server_settings(control_plane)?
        .as_ref()
        .and_then(|v| v.get("oidcIssuer")?.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            fail(&format!(
                "the server at {control_plane} does not publish its sign-in service (no oidcIssuer in {control_plane}/config.json); give it with --issuer or SMITH_OIDC_ISSUER"
            ))
        })
}

/// Where to sign in: `--issuer` when given, else the server's own issuer. One of the two is
/// required: smith never guesses an address.
fn config(
    issuer: Option<String>,
    client_id: Option<String>,
    control_plane: Option<String>,
) -> Result<Config, Fail> {
    let server = control_plane
        .filter(|s| !s.trim().is_empty())
        .map(|cp| ls_connector::parse_endpoint(&cp))
        .transpose()?;
    let issuer = match (issuer.filter(|s| !s.trim().is_empty()), &server) {
        (Some(i), _) => i,
        (None, Some(cp)) => issuer_from_server(cp)?,
        (None, None) => {
            return Err(usage(
                "give the Locksmith server's address with --control-plane-url (or LOCKSMITH_CONTROL_PLANE_URL), or the sign-in service with --issuer (or SMITH_OIDC_ISSUER)",
            ));
        }
    };
    let issuer = ls_connector::parse_endpoint(&issuer).map_err(|_| {
        fail(&format!(
            "the issuer address {issuer} must be an https URL (http only on localhost)"
        ))
    })?;
    let client_id = client_id.unwrap_or_else(|| DEFAULT_CLIENT_ID.to_owned());
    if client_id.trim().is_empty() {
        return Err(fail("client id must not be empty"));
    }
    Ok(Config {
        issuer,
        client_id,
        server,
    })
}

pub fn run(
    json: bool,
    issuer: Option<String>,
    client_id: Option<String>,
    control_plane: Option<String>,
) -> Result<ExitCode, Fail> {
    let cfg = config(issuer, client_id, control_plane)?;
    let show = |p: &Prompt| {
        let mut e = std::io::stderr();
        let _ = writeln!(
            e,
            "To sign in, open {} and enter the code:",
            p.verification_uri
        );
        let _ = writeln!(e, "  {}", p.user_code);
        if let Some(u) = p.verification_uri_complete {
            let _ = writeln!(e, "or open {u}");
        }
        let _ = writeln!(e, "Waiting for approval...");
    };
    sign_in(&cfg, &KeyringTokenStore, &show, &std::thread::sleep)?;
    if json {
        println!("{}", json!({ "status": "logged_in", "kind": "user" }));
    } else {
        println!("logged in as a user (token stored in the OS keystore)");
    }
    Ok(ExitCode::Ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const BASE: &str = "/realms/locksmith/protocol/openid-connect";

    #[derive(Default)]
    struct Mem(Mutex<Option<(String, Option<String>, About)>>);
    impl TokenStore for Mem {
        fn save(&self, t: &TokenSet) -> Result<(), Fail> {
            *self.0.lock().unwrap() = Some((
                t.access.expose_secret().to_owned(),
                t.refresh.as_ref().map(|r| r.expose_secret().to_owned()),
                t.about.clone(),
            ));
            Ok(())
        }
        fn load(&self) -> Result<Option<TokenSet>, Fail> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .clone()
                .map(|(a, r, about)| TokenSet {
                    access: a.into(),
                    refresh: r.map(Into::into),
                    about,
                }))
        }
        fn clear(&self) -> Result<(), Fail> {
            *self.0.lock().unwrap() = None;
            Ok(())
        }
    }

    /// The issuer's discovery document, with `extra` fields.
    async fn discovery(s: &MockServer, extra: serde_json::Value) {
        let issuer = format!("{}/realms/locksmith", s.uri());
        let mut doc = json!({
            "issuer": issuer, "token_endpoint": format!("{}{BASE}/token", s.uri()),
        });
        doc.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        Mock::given(method("GET"))
            .and(path("/realms/locksmith/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_json(doc))
            .mount(s)
            .await;
    }

    /// A store holding a sign-in whose access token ends in `secs` seconds.
    fn signed_in(s: &MockServer, secs: i64) -> std::sync::Arc<Mem> {
        let about = About {
            server: Some("https://vault.acme.test".into()),
            issuer: format!("{}/realms/locksmith", s.uri()),
            client_id: "smith-cli".into(),
            expires_at: now() + secs,
        };
        std::sync::Arc::new(Mem(Mutex::new(Some((
            "OLD_ACCESS".into(),
            Some("OLD_REFRESH".into()),
            about,
        )))))
    }

    async fn run_fresh(store: &std::sync::Arc<Mem>) -> Result<Option<TokenSet>, Fail> {
        let st = store.clone();
        tokio::task::spawn_blocking(move || fresh(&*st))
            .await
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_token_that_still_works_is_used_as_it_is() {
        let s = MockServer::start().await; // answers 404 to anything asked of it
        let Ok(Some(t)) = run_fresh(&signed_in(&s, 120)).await else {
            panic!()
        };
        assert_eq!(t.access.expose_secret(), "OLD_ACCESS");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_expired_token_is_renewed_and_stored() {
        let s = MockServer::start().await;
        discovery(&s, json!({})).await;
        Mock::given(method("POST"))
            .and(path(format!("{BASE}/token")))
            .and(body_string_contains("grant_type=refresh_token"))
            .and(body_string_contains("refresh_token=OLD_REFRESH"))
            .and(body_string_contains("client_id=smith-cli"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "NEW_ACCESS", "token_type": "Bearer", "expires_in": 300
            })))
            .expect(1)
            .mount(&s)
            .await;
        let store = signed_in(&s, 10);
        let Ok(Some(t)) = run_fresh(&store).await else {
            panic!()
        };
        assert_eq!(t.access.expose_secret(), "NEW_ACCESS");
        let (access, refresh, about) = store.0.lock().unwrap().clone().unwrap();
        assert_eq!(access, "NEW_ACCESS");
        // The issuer sent no new refresh token, so the old one is kept.
        assert_eq!(refresh.as_deref(), Some("OLD_REFRESH"));
        assert_eq!(about.server.as_deref(), Some("https://vault.acme.test"));
        assert!(about.expires_at > now() + 200);
        // The next command finds it good and asks for nothing (`expect(1)`).
        assert!(run_fresh(&store).await.is_ok());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_sign_in_the_issuer_ended_says_to_sign_in_again() {
        let s = MockServer::start().await;
        discovery(&s, json!({})).await;
        Mock::given(method("POST"))
            .and(path(format!("{BASE}/token")))
            .respond_with(ResponseTemplate::new(400).set_body_json(
                json!({"error": "invalid_grant", "error_description": "BODY_CANARY"}),
            ))
            .mount(&s)
            .await;
        let Err(Fail(_, msg)) = run_fresh(&signed_in(&s, 0)).await else {
            panic!()
        };
        assert_eq!(msg, "your sign-in has ended: run smith login --user again");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn signing_out_forgets_the_tokens_and_ends_the_sign_in() {
        let s = MockServer::start().await;
        let revoke = format!("{}{BASE}/revoke", s.uri());
        discovery(&s, json!({ "revocation_endpoint": revoke })).await;
        Mock::given(method("POST"))
            .and(path(format!("{BASE}/revoke")))
            .and(body_string_contains("token=OLD_REFRESH"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&s)
            .await;
        let store = signed_in(&s, 120);
        let out = |st: std::sync::Arc<Mem>| async move {
            tokio::task::spawn_blocking(move || sign_out_of(&*st))
                .await
                .unwrap()
        };
        assert!(matches!(out(store.clone()).await, Ok(true)));
        assert!(store.0.lock().unwrap().is_none());
        assert!(matches!(out(store).await, Ok(false)));
        // The tokens go even when the issuer cannot be asked.
        let gone = signed_in(&s, 120);
        gone.0.lock().unwrap().as_mut().unwrap().2.issuer = "http://127.0.0.1:1".into();
        assert!(matches!(out(gone.clone()).await, Ok(true)));
        assert!(gone.0.lock().unwrap().is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_issuer_without_device_sign_in_or_with_another_name_is_refused() {
        let s = MockServer::start().await;
        discovery(&s, json!({})).await;
        let store = std::sync::Arc::new(Mem::default());
        let (r, shown) = run_sign_in(cfg(&s), store.clone()).await;
        let Err(Fail(_, msg)) = r else { panic!() };
        assert!(msg.contains("does not offer the device sign-in"), "{msg}");
        assert!(shown.is_empty());

        let other = MockServer::start().await;
        discovery(&other, json!({ "issuer": "https://elsewhere.test" })).await;
        let (r, _) = run_sign_in(cfg(&other), store).await;
        assert!(r.is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_keystore_fails_before_the_code_is_shown() {
        struct Broken;
        impl TokenStore for Broken {
            fn save(&self, _: &TokenSet) -> Result<(), Fail> {
                panic!("must not get this far")
            }
            fn load(&self) -> Result<Option<TokenSet>, Fail> {
                Err(fail("no keystore"))
            }
            fn clear(&self) -> Result<(), Fail> {
                Ok(())
            }
        }
        let s = MockServer::start().await;
        device_ok(&s).await;
        let cfg = cfg(&s);
        let r = tokio::task::spawn_blocking(move || {
            sign_in(&cfg, &Broken, &|_| panic!("no code yet"), &|_| {})
        })
        .await
        .unwrap();
        let Err(Fail(_, msg)) = r else { panic!() };
        assert_eq!(msg, "no keystore");
    }

    fn cfg(server: &MockServer) -> Config {
        Config {
            issuer: format!("{}/realms/locksmith", server.uri()),
            client_id: "smith-cli".into(),
            server: None,
        }
    }

    /// Discovery that offers the device sign-in.
    async fn device_offered(s: &MockServer) {
        let url = format!("{}{BASE}/auth/device", s.uri());
        discovery(s, json!({ "device_authorization_endpoint": url })).await;
    }

    async fn device_ok(s: &MockServer) {
        device_offered(s).await;
        Mock::given(method("POST"))
            .and(path(format!("{BASE}/auth/device")))
            .and(body_string_contains("client_id=smith-cli"))
            .and(body_string_contains("code_challenge_method=S256"))
            .and(body_string_contains("code_challenge="))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "device_code": "DEVICE_CODE_CANARY",
                "user_code": "WDJB-MJHT",
                "verification_uri": "https://issuer.test/device",
                "verification_uri_complete": "https://issuer.test/device?user_code=WDJB-MJHT",
                "expires_in": 600,
                "interval": 1
            })))
            .mount(s)
            .await;
    }

    async fn run_sign_in(
        cfg: Config,
        store: std::sync::Arc<Mem>,
    ) -> (Result<(), Fail>, Vec<String>) {
        tokio::task::spawn_blocking(move || {
            let shown = Mutex::new(Vec::new());
            let r = sign_in(
                &cfg,
                &*store,
                &|p| {
                    shown
                        .lock()
                        .unwrap()
                        .push(format!("{} {}", p.verification_uri, p.user_code))
                },
                &|_| {},
            );
            (r, shown.into_inner().unwrap())
        })
        .await
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pending_then_approved_stores_tokens() {
        let s = MockServer::start().await;
        device_ok(&s).await;
        // First poll: authorization_pending; then the tokens.
        Mock::given(method("POST"))
            .and(path(format!("{BASE}/token")))
            .and(body_string_contains("device_code=DEVICE_CODE_CANARY"))
            .and(body_string_contains("grant_type=urn"))
            .and(body_string_contains("code_verifier="))
            .respond_with(
                ResponseTemplate::new(400).set_body_json(json!({"error": "authorization_pending"})),
            )
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&s)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("{BASE}/token")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "ACCESS_CANARY", "refresh_token": "REFRESH_CANARY",
                "token_type": "Bearer", "expires_in": 300
            })))
            .with_priority(2)
            .mount(&s)
            .await;
        let store = std::sync::Arc::new(Mem::default());
        let (r, shown) = run_sign_in(cfg(&s), store.clone()).await;
        assert!(r.is_ok());
        assert_eq!(shown, ["https://issuer.test/device WDJB-MJHT"]);
        let saved = store.0.lock().unwrap().clone().unwrap();
        assert_eq!(saved.0, "ACCESS_CANARY");
        assert_eq!(saved.1.as_deref(), Some("REFRESH_CANARY"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn denied_stores_nothing_and_leaks_nothing() {
        let s = MockServer::start().await;
        device_ok(&s).await;
        Mock::given(method("POST"))
            .and(path(format!("{BASE}/token")))
            .respond_with(ResponseTemplate::new(400).set_body_json(
                json!({"error": "access_denied", "error_description": "BODY_CANARY"}),
            ))
            .mount(&s)
            .await;
        let store = std::sync::Arc::new(Mem::default());
        let (r, _) = run_sign_in(cfg(&s), store.clone()).await;
        let Err(Fail(code, msg)) = r else {
            panic!("expected failure")
        };
        assert_eq!(code, ExitCode::Failure);
        assert_eq!(msg, "sign-in was denied");
        assert!(store.0.lock().unwrap().is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn expired_code_is_reported() {
        let s = MockServer::start().await;
        device_ok(&s).await;
        Mock::given(method("POST"))
            .and(path(format!("{BASE}/token")))
            .respond_with(
                ResponseTemplate::new(400).set_body_json(json!({"error": "expired_token"})),
            )
            .mount(&s)
            .await;
        let store = std::sync::Arc::new(Mem::default());
        let (r, _) = run_sign_in(cfg(&s), store.clone()).await;
        let Err(Fail(_, msg)) = r else { panic!() };
        assert!(msg.contains("expired"), "{msg}");
        assert!(store.0.lock().unwrap().is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn device_endpoint_refusal_does_not_echo_body() {
        let s = MockServer::start().await;
        device_offered(&s).await;
        Mock::given(method("POST"))
            .and(path(format!("{BASE}/auth/device")))
            .respond_with(ResponseTemplate::new(400).set_body_json(
                json!({"error": "unauthorized_client", "error_description": "BODY_CANARY"}),
            ))
            .mount(&s)
            .await;
        let store = std::sync::Arc::new(Mem::default());
        let (r, _) = run_sign_in(cfg(&s), store.clone()).await;
        let Err(Fail(_, msg)) = r else { panic!() };
        assert!(!msg.contains("BODY_CANARY"), "{msg}");
        assert!(store.0.lock().unwrap().is_none());
    }

    #[test]
    fn issuer_must_be_https_or_loopback() {
        let Err(Fail(_, msg)) = config(
            Some("http://issuer.example.com/realms/x".into()),
            None,
            None,
        ) else {
            panic!()
        };
        assert!(msg.contains("http://issuer.example.com/realms/x"), "{msg}");
        let Ok(c) = config(
            Some("https://issuer.example.com/realms/x/".into()),
            None,
            None,
        ) else {
            panic!()
        };
        assert_eq!(c.issuer, "https://issuer.example.com/realms/x");
        assert_eq!(c.client_id, "smith-cli");
    }

    #[test]
    fn no_issuer_and_no_server_is_a_usage_error() {
        let Err(Fail(code, msg)) = config(None, None, None) else {
            panic!()
        };
        assert_eq!(code, ExitCode::Usage);
        assert!(msg.contains("--control-plane-url"), "{msg}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn issuer_comes_from_the_server() {
        let s = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/config.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "apiUrl": "/", "oidcIssuer": "https://auth.example.com/realms/locksmith"
            })))
            .mount(&s)
            .await;
        let uri = s.uri();
        let c = tokio::task::spawn_blocking(move || config(None, None, Some(uri)))
            .await
            .unwrap();
        let Ok(c) = c else { panic!() };
        assert_eq!(c.issuer, "https://auth.example.com/realms/locksmith");
        assert_eq!(c.client_id, "smith-cli");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_server_without_an_issuer_is_named() {
        let s = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/config.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"apiUrl": "/"})))
            .mount(&s)
            .await;
        let uri = s.uri();
        let u2 = uri.clone();
        let r = tokio::task::spawn_blocking(move || config(None, None, Some(u2)))
            .await
            .unwrap();
        let Err(Fail(_, msg)) = r else { panic!() };
        assert!(msg.contains(&uri) && msg.contains("--issuer"), "{msg}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_unreachable_issuer_is_named() {
        // A port nothing listens on.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let cfg = Config {
            issuer: format!("http://127.0.0.1:{port}/realms/locksmith"),
            client_id: "smith-cli".into(),
            server: None,
        };
        let issuer = cfg.issuer.clone();
        let store = std::sync::Arc::new(Mem::default());
        let (r, _) = run_sign_in(cfg, store).await;
        let Err(Fail(_, msg)) = r else { panic!() };
        assert_eq!(
            msg,
            format!("could not reach the sign-in service at {issuer}")
        );
    }
}
