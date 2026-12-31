//! The sign-in against a server and an issuer in one, on this computer. The other modules' tests use them too.

use super::*;
use std::collections::HashMap;
use std::sync::Arc;

/// The keystore, in memory.
#[derive(Default, Clone)]
pub struct Mem(Arc<Mutex<Option<(String, About)>>>);

impl Store for Mem {
    fn save(&self, refresh: &SecretString, about: &About) -> Result<()> {
        *self.0.lock().unwrap() = Some((refresh.expose_secret().into(), about.clone()));
        Ok(())
    }
    fn save_about(&self, about: &About) -> Result<()> {
        if let Some(s) = self.0.lock().unwrap().as_mut() {
            s.1 = about.clone();
        }
        Ok(())
    }
    fn load(&self) -> Result<Option<(SecretString, About)>> {
        let held = self.0.lock().unwrap().clone();
        Ok(held.map(|(r, a)| (SecretString::from(r), a)))
    }
    fn clear(&self) -> Result<()> {
        *self.0.lock().unwrap() = None;
        Ok(())
    }
}

type Answers = HashMap<String, Vec<(u16, String)>>;

#[derive(Default)]
struct Script {
    /// What each path answers, in order; the last one stays.
    answers: Answers,
    /// Every request, whole.
    seen: Vec<String>,
}

/// A Locksmith server and its sign-in service. The token endpoint hands out `at-1`, `rt-1`, then `at-2`, `rt-2`...
pub struct Server {
    pub url: String,
    script: Arc<Mutex<Script>>,
}

impl Server {
    pub fn start() -> Self {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let script = Arc::new(Mutex::new(Script::default()));
        let server = Self {
            url: url.clone(),
            script: script.clone(),
        };
        server.answer("/v1/me", &[(200, r#"{"ok":true}"#)]);
        let config = format!(r#"{{"apiUrl":"/","oidcIssuer":"{url}/realm"}}"#);
        server.answer("/config.json", &[(200, &config)]);
        let discovery = format!(
            r#"{{"issuer":"{url}/realm","authorization_endpoint":"{url}/auth","token_endpoint":"{url}/token","revocation_endpoint":"{url}/revoke"}}"#
        );
        server.answer(
            "/realm/.well-known/openid-configuration",
            &[(200, &discovery)],
        );
        std::thread::spawn(move || {
            let mut tokens = 0;
            for stream in l.incoming() {
                let mut s = stream.unwrap();
                let request = read_request(&mut s);
                let path = request.split_whitespace().nth(1).unwrap_or("").to_owned();
                let path = path.split('?').next().unwrap().to_owned();
                let mut script = script.lock().unwrap();
                script.seen.push(request);
                let (status, body) = match script.answers.get_mut(&path) {
                    Some(a) if a.len() > 1 => a.remove(0),
                    Some(a) => a[0].clone(),
                    None if path == "/token" => {
                        tokens += 1;
                        (
                            200,
                            format!(
                                r#"{{"access_token":"at-{tokens}","refresh_token":"rt-{tokens}","token_type":"Bearer","expires_in":300}}"#
                            ),
                        )
                    }
                    None => (200, "{}".into()),
                };
                let _ = write!(
                    s,
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        server
    }

    pub fn answer(&self, path: &str, answers: &[(u16, &str)]) {
        let list = answers.iter().map(|(s, b)| (*s, (*b).to_owned())).collect();
        self.script
            .lock()
            .unwrap()
            .answers
            .insert(path.into(), list);
    }

    fn all(&self, path: &str) -> Vec<String> {
        let at = |r: &&String| {
            r.split_whitespace()
                .nth(1)
                .is_some_and(|p| p.split('?').next() == Some(path))
        };
        self.script
            .lock()
            .unwrap()
            .seen
            .iter()
            .filter(at)
            .cloned()
            .collect()
    }

    /// The first request for `path`, which the app sends in the background.
    fn soon(&self, path: &str) -> String {
        let end = Instant::now() + SOON;
        loop {
            if let Some(r) = self.all(path).into_iter().next() {
                return r;
            }
            assert!(Instant::now() < end, "nothing came to {path}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The last request for `path`, whole.
    pub fn last(&self, path: &str) -> String {
        self.all(path).pop().unwrap_or_default()
    }

    fn about(&self) -> About {
        About {
            server: self.url.clone(),
            console: None,
            issuer: format!("{}/realm", self.url),
            client_id: CLIENT_ID.into(),
            resource: None,
            workspace: None,
            providers: Vec::new(),
        }
    }

    fn store(&self) -> Mem {
        stored(&self.about())
    }

    /// Signed in on an earlier run of the app: only the refresh token is there.
    pub fn signed_in(&self) -> Session {
        Session::new(self.store())
    }

    /// Signed in at this address, which serves only the console: its settings name the API's address.
    pub fn signed_in_for(&self, api: &Self, seal_key: &str) -> Session {
        let config = serde_json::json!({
            "apiUrl": api.url, "oidcIssuer": format!("{}/realm", api.url), "sealVerifyingKey": seal_key,
        });
        self.answer("/config.json", &[(200, &config.to_string())]);
        let about = settings(&Http::new().unwrap(), &self.url).unwrap();
        Session::new(stored(&about))
    }
}

fn stored(about: &About) -> Mem {
    let mem = Mem::default();
    mem.save(&SecretString::from("rt-0".to_owned()), about)
        .unwrap();
    mem
}

fn read_request(s: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = s.read(&mut buf).unwrap_or(0);
        data.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&data).into_owned();
        let done = text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
            let len = head.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().unwrap())
            });
            body.len() >= len.unwrap_or(0)
        });
        if done || n == 0 {
            return text;
        }
    }
}

/// Plays the browser: goes back to the app with `query`, where `{state}` is the real state.
struct Back(&'static str, Mutex<Option<Url>>);

fn back(query: &'static str) -> Back {
    Back(query, Mutex::default())
}

impl Browser for Back {
    fn open(&self, url: &str) -> Result<()> {
        let u = Url::parse(url).unwrap();
        let get = |k: &str| {
            u.query_pairs()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.into_owned())
                .unwrap()
        };
        let to = Url::parse(&get("redirect_uri")).unwrap();
        let query = self.0.replace("{state}", &get("state"));
        *self.1.lock().unwrap() = Some(u);
        std::thread::spawn(move || {
            // A browser asks for the icon too; it must not end the wait.
            for path in ["/favicon.ico".to_owned(), format!("{}?{query}", to.path())] {
                let mut s = TcpStream::connect(("127.0.0.1", to.port().unwrap())).unwrap();
                write!(s, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
                let _ = s.read_to_string(&mut String::new());
            }
        });
        Ok(())
    }
}

const SOON: Duration = Duration::from_secs(10);

#[test]
fn signs_in_with_only_the_servers_address() {
    let server = Server::start();
    let mem = Mem::default();
    let session = Session::new(mem.clone());
    assert!(!session.view().unwrap().signed_in);
    let browser = back("code=the-code&state={state}");
    let view = session
        .sign_in_within(&server.url, None, &browser, SOON)
        .unwrap();
    assert_eq!(
        serde_json::to_value(&view).unwrap(),
        serde_json::json!({"signed_in": true, "server": server.url, "workspace": null})
    );

    let page = browser.1.lock().unwrap().clone().unwrap();
    let q: HashMap<_, _> = page.query_pairs().into_owned().collect();
    assert_eq!(page.path(), "/auth");
    assert_eq!(q["client_id"], CLIENT_ID);
    assert_eq!(q["code_challenge_method"], "S256");
    assert!(q["redirect_uri"].starts_with("http://127.0.0.1:"));

    let asked = server.last("/token");
    assert!(asked.contains("grant_type=authorization_code"));
    assert!(asked.contains("code=the-code"));
    assert!(asked.contains("code_verifier="));
    assert_eq!(mem.load().unwrap().unwrap().0.expose_secret(), "rt-1");
    assert_eq!(session.pass(false).unwrap().token.expose_secret(), "at-1");
}

#[test]
fn the_server_can_name_the_apps_client() {
    let server = Server::start();
    let config = serde_json::json!({
        "apiUrl": "/", "oidcIssuer": format!("{}/realm", server.url), "desktopClientId": "7abc",
    });
    server.answer("/config.json", &[(200, &config.to_string())]);
    let session = Session::new(Mem::default());
    let browser = back("code=c&state={state}");
    session
        .sign_in_within(&server.url, None, &browser, SOON)
        .unwrap();
    let page = browser.1.lock().unwrap().clone().unwrap();
    assert!(page.query().unwrap().contains("client_id=7abc"));
    assert!(server.last("/token").contains("client_id=7abc"));
    session.pass(true).unwrap();
    let renewed = server.last("/token");
    assert!(renewed.contains("grant_type=refresh_token") && renewed.contains("client_id=7abc"));
    session.sign_out().unwrap();
    assert!(server.soon("/revoke").contains("client_id=7abc"));
}

#[test]
fn a_sign_in_saved_before_servers_named_a_client_still_works() {
    let old = r#"{"server":"https://x.example","issuer":"https://x.example/realm"}"#;
    let about: About = serde_json::from_str(old).unwrap();
    assert_eq!(about.client_id, CLIENT_ID);
}

#[test]
fn a_refused_or_forged_answer_signs_nobody_in() {
    let server = Server::start();
    for (query, kind) in [
        ("error=access_denied&state={state}", Kind::Denied),
        ("error=server_error&state={state}", Kind::Unavailable),
        ("code=c&state=forged", Kind::BadRequest),
    ] {
        let session = Session::new(Mem::default());
        let e = session
            .sign_in_within(&server.url, None, &back(query), SOON)
            .unwrap_err();
        assert_eq!(e.kind, kind, "{query}");
        assert!(!session.view().unwrap().signed_in);
    }
    assert!(server.all("/token").is_empty(), "no code was exchanged");
}

#[test]
fn an_address_the_closed_cloud_does_not_let_in_is_told_to_use_the_invited_one() {
    let server = Server::start();
    let e = Session::new(Mem::default())
        .sign_in_within(
            &server.url,
            Some(&Way::Google),
            &back("error=invalid_request&error_description=PreSignUp+failed+with+error+Sign-in+is+not+allowed+for+this+account.+&state={state}"),
            SOON,
        )
        .unwrap_err();
    assert_eq!(e.kind, Kind::Denied);
    assert!(
        e.message.contains("the invite was sent to"),
        "{}",
        e.message
    );
}

#[test]
fn a_way_the_console_does_not_offer_opens_no_browser() {
    let server = Server::start();
    let config = serde_json::json!({
        "apiUrl": "/", "oidcIssuer": format!("{}/realm", server.url), "oidcProviders": "google,email",
    });
    server.answer("/config.json", &[(200, &config.to_string())]);
    let session = Session::new(Mem::default());
    let browser = back("code=c&state={state}");
    let e = session
        .sign_in_within(&server.url, Some(&Way::Github), &browser, SOON)
        .unwrap_err();
    assert_eq!(
        e.message,
        "Signing in with GitHub is not available yet. Continue with Google or email instead."
    );
    assert!(browser.1.lock().unwrap().is_none());
    session
        .sign_in_within(&server.url, Some(&Way::Google), &browser, SOON)
        .unwrap();
}

#[test]
fn a_list_of_unknown_ways_to_sign_in_refuses_none() {
    let offers = |list: &[&str], way: &Way| {
        let list: Vec<String> = list.iter().map(|p| (*p).to_owned()).collect();
        offered(&list, way).is_ok()
    };
    assert!(offers(&[], &Way::Github));
    assert!(offers(&["okta", ""], &Way::Github));
    assert!(!offers(&["okta", "google"], &Way::Github));
}

#[test]
fn a_browser_that_never_comes_back_times_out() {
    struct Closed;
    impl Browser for Closed {
        fn open(&self, _: &str) -> Result<()> {
            Ok(())
        }
    }
    let server = Server::start();
    let e = Session::new(Mem::default())
        .sign_in_within(&server.url, None, &Closed, Duration::from_millis(100))
        .unwrap_err();
    assert_eq!(e.kind, Kind::Unavailable);
}

#[test]
fn a_cancelled_sign_in_stops_at_once_and_a_new_one_works() {
    /// The user cancels in the app once the browser is open.
    struct Cancels(Arc<Session>);
    impl Browser for Cancels {
        fn open(&self, _: &str) -> Result<()> {
            self.0.cancel_sign_in();
            Ok(())
        }
    }
    let server = Server::start();
    let session = Arc::new(Session::new(Mem::default()));
    let browser = Cancels(session.clone());
    let started = Instant::now();
    let e = session
        .sign_in_within(&server.url, None, &browser, SOON)
        .unwrap_err();
    assert_eq!(e.kind, Kind::Denied);
    assert!(started.elapsed() < SOON);
    assert!(!session.view().unwrap().signed_in);
    let again = back("code=c0de&state={state}");
    let view = session
        .sign_in_within(&server.url, None, &again, SOON)
        .unwrap();
    assert!(view.signed_in);
}

#[test]
fn an_address_must_be_a_locksmith_server_over_https() {
    assert_eq!(
        address("locksmith.example.com").unwrap(),
        "https://locksmith.example.com"
    );
    assert_eq!(
        address(" https://x.example/ ").unwrap(),
        "https://x.example"
    );
    for bad in [
        "",
        "http://locksmith.example.com",
        "ftp://x",
        "https://u:p@x.example",
    ] {
        assert_eq!(address(bad).unwrap_err().kind, Kind::BadRequest, "{bad}");
    }
    let server = Server::start();
    let http = Http::new().unwrap();
    for doc in ["{}", "not json", r#"{"oidcIssuer":"http://evil.example"}"#] {
        server.answer("/config.json", &[(200, doc)]);
        assert_eq!(
            settings(&http, &server.url).unwrap_err().kind,
            Kind::BadRequest
        );
    }
    let gone = settings(&http, "http://127.0.0.1:1").unwrap_err();
    assert_eq!(gone.kind, Kind::Unavailable);
}

#[test]
fn another_issuers_discovery_document_is_refused() {
    let server = Server::start();
    let doc = r#"{"issuer":"https://evil.example","token_endpoint":"https://evil.example/t"}"#;
    server.answer("/realm/.well-known/openid-configuration", &[(200, doc)]);
    let e = server.signed_in().pass(false).err().unwrap();
    assert_eq!(e.kind, Kind::Unavailable);
    assert!(
        server.all("/token").is_empty(),
        "the refresh token stayed here"
    );
}

#[test]
fn an_access_token_is_used_until_it_ends_and_the_new_refresh_token_is_kept() {
    let server = Server::start();
    let mem = server.store();
    let session = Session::new(mem.clone());
    assert_eq!(session.pass(false).unwrap().token.expose_secret(), "at-1");
    assert_eq!(session.pass(false).unwrap().token.expose_secret(), "at-1");
    assert!(server.last("/token").contains("refresh_token=rt-0"));
    assert_eq!(session.pass(true).unwrap().token.expose_secret(), "at-2");
    assert!(server.last("/token").contains("refresh_token=rt-1"));
    assert_eq!(mem.load().unwrap().unwrap().0.expose_secret(), "rt-2");
}

#[test]
fn a_sign_in_the_issuer_ended_is_forgotten_and_an_outage_is_not() {
    let server = Server::start();
    let mem = server.store();
    let session = Session::new(mem.clone());
    server.answer("/token", &[(503, "down")]);
    assert_eq!(session.pass(false).err().unwrap().kind, Kind::Unavailable);
    assert!(session.view().unwrap().signed_in);
    server.answer("/token", &[(400, r#"{"error":"invalid_grant"}"#)]);
    assert_eq!(session.pass(false).err().unwrap().kind, Kind::SignedOut);
    assert!(!session.view().unwrap().signed_in);
    assert!(mem.load().unwrap().is_none());
}

#[test]
fn signing_out_forgets_the_sign_in_and_ends_it_at_the_issuer() {
    let server = Server::start();
    let session = server.signed_in();
    assert!(!session.sign_out().unwrap().signed_in);
    assert!(server.soon("/revoke").contains("token=rt-0"));
    assert_eq!(session.pass(false).err().unwrap().kind, Kind::SignedOut);
    assert!(!session.sign_out().unwrap().signed_in);
}

#[test]
fn the_workspace_is_kept_over_a_restart_and_a_new_sign_in() {
    let server = Server::start();
    let mem = server.store();
    let session = Session::new(mem.clone());
    for bad in ["", "acme", "org_1\r\nx: y", "org_é"] {
        assert_eq!(
            session.choose_workspace(bad).unwrap_err().kind,
            Kind::BadRequest
        );
    }
    session.choose_workspace("org_1").unwrap();
    let again = Session::new(mem);
    assert_eq!(again.view().unwrap().workspace.as_deref(), Some("org_1"));
    let browser = back("code=c&state={state}");
    let view = again
        .sign_in_within(&server.url, None, &browser, SOON)
        .unwrap();
    assert_eq!(view.workspace.as_deref(), Some("org_1"));
    let nobody = Session::new(Mem::default());
    assert_eq!(
        nobody.choose_workspace("org_1").unwrap_err().kind,
        Kind::SignedOut
    );
}

#[test]
fn only_web_pages_are_opened() {
    let e = SystemBrowser.open("file:///etc/passwd").unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
}

#[test]
fn the_address_the_settings_came_from_is_kept_beside_the_apis() {
    let (api, console) = (Server::start(), Server::start());
    let pass = console.signed_in_for(&api, "").pass(false).unwrap();
    assert_eq!((pass.server, pass.console), (api.url.clone(), console.url));
    // One address for both, and a sign-in stored before the app kept the second.
    let old = format!(r#"{{"server":"{0}","issuer":"{0}/realm"}}"#, api.url);
    let old = Session::new(stored(&serde_json::from_str(&old).unwrap()));
    for session in [api.signed_in(), old] {
        let pass = session.pass(false).unwrap();
        assert_eq!(pass.console, api.url);
        assert_eq!(pass.server, api.url);
    }
}

#[test]
fn the_browser_goes_straight_to_the_way_the_user_chose() {
    const SSO: &str = "/v1/sso/discover";
    let server = Server::start();
    let session = Session::new(Mem::default());
    let sso = Way::Sso("dana@acme.example".into());
    server.answer(SSO, &[(200, r#"{"connection":"c0ffee"}"#)]);
    for (way, want) in [
        (Way::Github, vec![("kc_idp_hint", "github")]),
        (Way::Google, vec![("kc_idp_hint", "google")]),
        (
            sso.clone(),
            vec![
                ("kc_idp_hint", "c0ffee"),
                ("login_hint", "dana@acme.example"),
            ],
        ),
    ] {
        let browser = back("code=c&state={state}");
        session
            .sign_in_within(&server.url, Some(&way), &browser, SOON)
            .unwrap();
        let page = browser.1.lock().unwrap().clone().unwrap();
        let q: HashMap<_, _> = page.query_pairs().into_owned().collect();
        for (name, value) in want {
            assert_eq!(q[name], value);
        }
    }
    assert!(
        server
            .last(SSO)
            .ends_with(r#"{"email":"dana@acme.example"}"#)
    );

    // The hosted service names them its own way, and asks which account instead of going back to the last one.
    let mut about = server.about();
    about.issuer = "https://cognito-idp.eu-west-1.amazonaws.com/pool".into();
    let http = Http::new().unwrap();
    for (way, want) in [
        (Way::Github, vec![("identity_provider", "GitHub")]),
        (
            Way::Google,
            vec![
                ("identity_provider", "Google"),
                ("prompt", "select_account"),
            ],
        ),
        (Way::Email, vec![("prompt", "login")]),
        (
            sso,
            vec![
                ("identity_provider", "c0ffee"),
                ("login_hint", "dana@acme.example"),
            ],
        ),
    ] {
        let got = hints(&http, &about, &way, &|| false).unwrap();
        let got: Vec<_> = got.iter().map(|(n, v)| (*n, v.as_str())).collect();
        assert_eq!(got, want);
    }
    assert!(
        hints(&http, &server.about(), &Way::Email, &|| false)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn an_address_without_single_sign_on_opens_no_browser() {
    let server = Server::start();
    let session = Session::new(Mem::default());
    let way = Way::Sso("dana@acme.example".into());
    for (status, body, says) in [
        (200, r#"{"connection":null}"#, "isn't set up"),
        (400, "{}", "isn't set up"),
        (404, "<html>", "isn't set up"),
        (500, "{}", "Try again"),
    ] {
        server.answer("/v1/sso/discover", &[(status, body)]);
        let browser = back("code=c&state={state}");
        let e = session
            .sign_in_within(&server.url, Some(&way), &browser, SOON)
            .unwrap_err();
        assert!(e.message.contains(says), "{status}: {}", e.message);
        assert!(browser.1.lock().unwrap().is_none());
    }
}

#[test]
fn a_server_that_is_starting_is_asked_for_the_single_sign_on_again() {
    let server = Server::start();
    server.answer(
        "/v1/sso/discover",
        &[(500, "{}"), (200, r#"{"connection":"c0ffee"}"#)],
    );
    let http = Http::new().unwrap();
    let find =
        |stopped: &dyn Fn() -> bool| connection(&http, &server.url, "dana@acme.example", stopped);
    assert_eq!(find(&|| true).unwrap_err().kind, Kind::Denied);
    assert!(server.all("/v1/sso/discover").is_empty(), "cancelled");
    assert_eq!(find(&|| false).unwrap(), "c0ffee");
}

#[test]
fn a_user_the_server_does_not_let_in_is_not_signed_in_and_learns_why() {
    let server = Server::start();
    let problem = |slug: &str, detail: &str| {
        serde_json::json!({"type": format!("urn:locksmith:problem:{slug}"), "detail": detail})
            .to_string()
    };
    for (status, body, says) in [
        (401, "{}".to_owned(), "rejected"),
        (
            403,
            problem("not-invited", "Ask Dana for an invite."),
            "Ask Dana",
        ),
        (
            403,
            r#"{"type":"urn:locksmith:problem:email-verification-required"}"#.to_owned(),
            "Verify your email",
        ),
    ] {
        server.answer("/v1/auth/sign-in", &[(status, &body)]);
        let mem = Mem::default();
        let e = Session::new(mem.clone())
            .sign_in_within(&server.url, None, &back("code=c&state={state}"), SOON)
            .unwrap_err();
        assert_eq!(e.kind, Kind::Denied);
        assert!(e.message.contains(says), "{}", e.message);
        assert!(mem.load().unwrap().is_none(), "nothing is kept");
    }
}

#[test]
fn a_sign_in_is_recorded_once_the_server_has_started_and_so_is_signing_out() {
    const IN: &str = "/v1/auth/sign-in";
    let server = Server::start();
    // The last answer is about one workspace: the window has a page for it.
    let method = r#"{"type":"urn:locksmith:problem:sign-in-method-not-allowed"}"#;
    server.answer(IN, &[(503, "{}"), (403, method)]);
    let session = Session::new(Mem::default());
    let browser = back("code=c&state={state}");
    let view = session
        .sign_in_within(&server.url, None, &browser, SOON)
        .unwrap();
    assert!(view.signed_in);
    assert_eq!(server.all(IN).len(), 2);
    assert!(server.last(IN).contains("Bearer at-1"));
    session.sign_out().unwrap();
    assert!(server.soon("/v1/auth/sign-out").contains("Bearer at-1"));
    assert!(server.soon("/revoke").contains("token=rt-1"));
}

#[derive(Default)]
struct Drawer(Mutex<HashMap<String, String>>);

impl Entries for Arc<Drawer> {
    fn read(&self, key: &str) -> Result<Option<Zeroizing<String>>> {
        Ok(self.0.lock().unwrap().get(key).cloned().map(Zeroizing::new))
    }
    fn write(&self, key: &str, value: &str) -> Result<()> {
        self.0.lock().unwrap().insert(key.into(), value.into());
        Ok(())
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }
}

fn sign_in_at(workspace: Option<&str>) -> About {
    About {
        server: "https://ls.example".into(),
        console: None,
        issuer: "https://id.example".into(),
        client_id: default_client(),
        resource: None,
        workspace: workspace.map(str::to_owned),
        providers: Vec::new(),
    }
}

#[test]
fn the_sign_in_is_one_entry_of_the_keychain() {
    let drawer = Arc::new(Drawer::default());
    let names = || {
        let mut all: Vec<_> = drawer.0.lock().unwrap().keys().cloned().collect();
        all.sort();
        all
    };
    let store = Keystore(drawer.clone());
    assert!(store.load().unwrap().is_none());
    assert!(
        store.save_about(&sign_in_at(None)).is_err(),
        "nobody is signed in"
    );
    store
        .save(&SecretString::from("rt-1"), &sign_in_at(None))
        .unwrap();
    store.save_about(&sign_in_at(Some("org_a"))).unwrap();
    assert_eq!(names(), [SESSION_KEY]);
    let (refresh, about) = store.load().unwrap().unwrap();
    assert_eq!(refresh.expose_secret(), "rt-1");
    assert_eq!(about, sign_in_at(Some("org_a")));
    store.clear().unwrap();
    assert!(names().is_empty() && store.load().unwrap().is_none());
}

#[test]
fn a_sign_in_of_an_earlier_version_is_moved_and_one_that_is_broken_is_not() {
    let drawer = Arc::new(Drawer::default());
    let store = Keystore(drawer.clone());
    drawer.write(ABOUT_KEY, "not json").unwrap();
    assert!(store.load().unwrap().is_none());
    let about = serde_json::to_string(&sign_in_at(Some("org_a"))).unwrap();
    drawer.write(ABOUT_KEY, &about).unwrap();
    assert!(store.load().unwrap().is_none(), "it has no refresh token");
    drawer.write(REFRESH_KEY, "rt-1").unwrap();
    drawer.write("access-token", "at-1").unwrap();
    for _ in 0..2 {
        let (refresh, about) = store.load().unwrap().unwrap();
        assert_eq!(refresh.expose_secret(), "rt-1");
        assert_eq!(about, sign_in_at(Some("org_a")));
        assert_eq!(drawer.0.lock().unwrap().len(), 1);
    }
    drawer.write(SESSION_KEY, "{}").unwrap();
    assert!(store.load().unwrap().is_none());
}
