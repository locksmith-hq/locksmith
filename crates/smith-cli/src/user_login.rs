//! `smith login --user` (T1 task 6.3, design decisions 4 and 5).
//!
//! The OAuth device authorization grant (RFC 8628) against the OIDC issuer: the CLI prints a
//! verification URL and a short user code, the person approves in any browser, and the CLI polls
//! the token endpoint. Every request carries PKCE (S256, RFC 7636): the bundled sign-in service's
//! `smith-cli` client requires it, and it binds the polling to this process.
//!
//! The issuer is `--issuer` (`SMITH_OIDC_ISSUER`) when given; otherwise the one the server
//! at `--control-plane-url` (`LOCKSMITH_CONTROL_PLANE_URL`) publishes for its console in
//! `/config.json`, so a self-hosted install needs nothing but its own address. The protocol is the `oauth2` crate; the tokens go straight into the OS
//! keystore (`keyring`) and are held only in `secrecy` types. Nothing here prints, logs or
//! serializes a token; errors are fixed slugs (no issuer body is echoed). The user code and the
//! verification URL are not secrets and are shown on stderr so `--json` stdout stays clean.

use std::io::Write;
use std::time::Duration;

use ls_core::ExitCode;
use oauth2::basic::BasicClient;
use oauth2::{
    AuthUrl, ClientId, DeviceAuthorizationUrl, EndpointNotSet, EndpointSet, PkceCodeChallenge,
    Scope, StandardDeviceAuthorizationResponse, TokenResponse, TokenUrl,
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;

use crate::Fail;

const KEYSTORE_SERVICE: &str = "locksmith-cli";
const ACCESS_KEY: &str = "user-access-token";
const REFRESH_KEY: &str = "user-refresh-token";
/// The Locksmith server the stored tokens were issued for (`--control-plane-url` at sign-in).
const SERVER_KEY: &str = "user-server";
/// The device-grant client of the bundled sign-in service's realm.
const DEFAULT_CLIENT_ID: &str = "smith-cli";
/// Largest `/config.json` read from the server.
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
    /// The Locksmith server the tokens are for, when the sign-in named one. Only that server is
    /// ever sent the access token.
    pub server: Option<String>,
}

/// Where tokens persist. The real one is the OS keystore; tests use an in-memory store.
pub trait TokenStore {
    fn save(&self, tokens: &TokenSet) -> Result<(), Fail>;
}

pub struct KeyringTokenStore;

fn ks_err(e: keyring::Error) -> Fail {
    // keyring errors describe the platform failure, never the stored value.
    Fail(ExitCode::Failure, format!("OS keystore error: {e}"))
}

fn entry(key: &str) -> Result<keyring::Entry, Fail> {
    keyring::Entry::new(KEYSTORE_SERVICE, key).map_err(ks_err)
}

fn delete_entry(key: &str) -> Result<(), Fail> {
    match entry(key)?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(ks_err(e)),
    }
}

impl TokenStore for KeyringTokenStore {
    fn save(&self, tokens: &TokenSet) -> Result<(), Fail> {
        entry(ACCESS_KEY)?
            .set_password(tokens.access.expose_secret())
            .map_err(ks_err)?;
        let refresh = match &tokens.refresh {
            Some(r) => entry(REFRESH_KEY)?
                .set_password(r.expose_secret())
                .map_err(ks_err),
            None => delete_entry(REFRESH_KEY),
        };
        let saved = refresh.and_then(|()| match &tokens.server {
            Some(s) => entry(SERVER_KEY)?.set_password(s).map_err(ks_err),
            None => delete_entry(SERVER_KEY),
        });
        if saved.is_err() {
            // Never leave a partial set behind.
            let _ = delete_entry(ACCESS_KEY);
            let _ = delete_entry(REFRESH_KEY);
            let _ = delete_entry(SERVER_KEY);
        }
        saved
    }
}

/// The access token `smith login --user` stored, if any, and the server it was issued for
/// (`smith support-bundle` reads that server's logs with it). Held only as a `SecretString`;
/// never printed.
pub fn stored_access_token() -> Result<Option<(SecretString, Option<String>)>, Fail> {
    let read = |key| match entry(key)?.get_password() {
        Ok(t) => Ok(Some(t)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(ks_err(e)),
    };
    let Some(token) = read(ACCESS_KEY)? else {
        return Ok(None);
    };
    Ok(Some((SecretString::from(token), read(SERVER_KEY)?)))
}

#[derive(Debug, Clone)]
pub struct Config {
    pub issuer: String,
    pub client_id: String,
    /// The Locksmith server signed in to (`--control-plane-url`), stored with the tokens.
    pub server: Option<String>,
}

impl Config {
    fn endpoint(&self, name: &str) -> String {
        format!("{}/protocol/openid-connect/{name}", self.issuer)
    }
}

type DeviceClient =
    BasicClient<EndpointSet, EndpointSet, EndpointNotSet, EndpointNotSet, EndpointSet>;

fn build_client(cfg: &Config) -> Result<DeviceClient, Fail> {
    let bad = |_| fail(&format!("the issuer address {} is not usable", cfg.issuer));
    let c = BasicClient::new(ClientId::new(cfg.client_id.clone()))
        .set_auth_uri(AuthUrl::new(cfg.endpoint("auth")).map_err(bad)?)
        .set_token_uri(TokenUrl::new(cfg.endpoint("token")).map_err(bad)?);
    Ok(c.set_device_authorization_url(
        DeviceAuthorizationUrl::new(cfg.endpoint("auth/device")).map_err(bad)?,
    ))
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

/// What is shown to the person: the page and the code to type. Not secrets.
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
    let client = build_client(cfg)?;
    let http = Http::new()?;
    let issuer = cfg.issuer.as_str();
    let unreachable = || fail(&format!("could not reach the sign-in service at {issuer}"));
    let unusable = || {
        fail(&format!(
            "the sign-in service at {issuer} gave an answer smith could not read; check that it is the issuer address"
        ))
    };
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
                E::Request(_) => unreachable(),
                _ => unusable(),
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
                E::Request(_) => unreachable(),
                _ => unusable(),
            }
        })?;
    store.save(&TokenSet {
        access: SecretString::from(resp.access_token().secret().clone()),
        refresh: resp
            .refresh_token()
            .map(|r| SecretString::from(r.secret().clone())),
        server: cfg.server.clone(),
    })
}

/// The issuer the server at `control_plane` publishes for its console (`/config.json`,
/// `oidcIssuer`). Public settings only; nothing is sent but the request.
fn issuer_from_server(control_plane: &str) -> Result<String, Fail> {
    use std::io::Read;
    let url = format!("{control_plane}/config.json");
    let unreachable = || {
        fail(&format!(
            "could not reach the Locksmith server at {control_plane}"
        ))
    };
    let client = ls_http::blocking_builder()
        .map_err(|_| fail("could not set up a secure connection"))?
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|_| fail("could not set up a secure connection"))?;
    let resp = client
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .map_err(|_| unreachable())?;
    let no_issuer = || {
        fail(&format!(
            "the server at {control_plane} does not publish its sign-in service (no oidcIssuer in {url}); give it with --issuer or SMITH_OIDC_ISSUER"
        ))
    };
    if !resp.status().is_success() {
        return Err(no_issuer());
    }
    let mut body = Vec::new();
    resp.take(MAX_SETTINGS)
        .read_to_end(&mut body)
        .map_err(|_| unreachable())?;
    let v: serde_json::Value = serde_json::from_slice(&body).map_err(|_| no_issuer())?;
    v.get("oidcIssuer")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(no_issuer)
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
    struct Mem(Mutex<Option<(String, Option<String>)>>);
    impl TokenStore for Mem {
        fn save(&self, t: &TokenSet) -> Result<(), Fail> {
            *self.0.lock().unwrap() = Some((
                t.access.expose_secret().to_owned(),
                t.refresh.as_ref().map(|r| r.expose_secret().to_owned()),
            ));
            Ok(())
        }
    }

    fn cfg(server: &MockServer) -> Config {
        Config {
            issuer: format!("{}/realms/locksmith", server.uri()),
            client_id: "smith-cli".into(),
            server: None,
        }
    }

    async fn device_ok(s: &MockServer) {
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
