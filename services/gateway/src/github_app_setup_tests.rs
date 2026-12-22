use super::*;
use axum::body::Body;
use axum::http::Request;
use secrecy::SecretString;
use tower::ServiceExt;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TOKEN: &str = "test-only-gateway-service-token-0123456789";
const PUBLIC: &str = "https://gw.example.test";
const CONSOLE: &str = "https://console.example.test";
const BINDING: &str = "binding-handed-to-the-admins-console";

/// A fresh 2048-bit RSA key (PKCS#8 PEM), or `None` where `openssl` is not installed.
fn rsa_key() -> Option<String> {
    let out = std::process::Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8(out.stdout).ok())
        .flatten()
}

struct World {
    router: Router,
    apps: Arc<Apps>,
    file: PathBuf,
    _dir: tempfile::TempDir,
}

fn world(github: &MockServer, file: bool, env_app: bool) -> World {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("github-app.json");
    let base = Url::parse(&github.uri()).unwrap();
    let apps = Arc::new(Apps::default());
    let setup = Setup::new(file.then(|| path.clone()), env_app).at(base.clone(), base);
    let http =
        crate::http_client::build(Duration::from_secs(2), Duration::from_secs(5), None).unwrap();
    let control_plane = Arc::new(
        ControlPlane::new(
            Url::parse("http://127.0.0.1:9").unwrap(),
            Uuid::nil(),
            SecretString::from(TOKEN),
        )
        .unwrap(),
    );
    let router = router(SetupState {
        control_plane,
        apps: apps.clone(),
        setup: Arc::new(setup),
        public_url: Some(Url::parse(PUBLIC).unwrap()),
        console_url: Some(Url::parse(CONSOLE).unwrap()),
        http,
    });
    World {
        router,
        apps,
        file: path,
        _dir: dir,
    }
}

async fn call(router: &Router, req: Request<Body>) -> Response {
    router.clone().oneshot(req).await.unwrap()
}

async fn json(resp: Response) -> serde_json::Value {
    let b = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&b).unwrap()
}

async fn text(resp: Response) -> String {
    let b = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    String::from_utf8(b.to_vec()).unwrap()
}

fn binding_hash(binding: &str) -> String {
    B64URL.encode(hash(binding))
}

async fn start_setup(w: &World, organization: Option<&str>) -> Response {
    let body =
        serde_json::json!({ "binding_hash": binding_hash(BINDING), "organization": organization });
    call(
        &w.router,
        Request::post(SETUPS_PATH)
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
}

async fn claim_with(w: &World, origin: &str, state: &str, binding: &str) -> Response {
    call(
        &w.router,
        Request::post(NEW_PATH)
            .header(header::ORIGIN, origin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({ "state": state, "binding": binding }).to_string(),
            ))
            .unwrap(),
    )
    .await
}

/// The cookie value a claim set.
fn cookie(resp: &Response) -> String {
    let set = resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set.starts_with("__Host-ls_github_app_setup="), "{set}");
    assert!(set.contains("HttpOnly") && set.contains("SameSite=Lax") && set.contains("Secure"));
    set.split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_owned()
}

async fn back_from_github(w: &World, state: &str, code: &str, cookie: Option<&str>) -> Response {
    let mut req = Request::get(format!("{CREATED_PATH}?code={code}&state={state}"));
    if let Some(c) = cookie {
        req = req.header(
            header::COOKIE,
            format!("other=1; __Host-ls_github_app_setup={c}"),
        );
    }
    call(&w.router, req.body(Body::empty()).unwrap()).await
}

async fn mount_conversion(github: &MockServer, code: &str, key: &str) {
    Mock::given(method("POST"))
        .and(path(format!("/app-manifests/{code}/conversions")))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "id": 4711,
            "slug": "locksmith-acme",
            "name": "Locksmith acme",
            "client_id": "Iv23liAcme",
            "client_secret": "test-only-client-secret",
            "webhook_secret": "test-only-webhook-secret",
            "pem": key,
            "html_url": "https://github.com/apps/locksmith-acme",
            "owner": { "login": "acme", "type": "Organization" },
        })))
        .mount(github)
        .await;
}

async fn status_of(w: &World) -> serde_json::Value {
    let resp = call(
        &w.router,
        Request::get(STATUS_PATH)
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    json(resp).await
}

#[tokio::test]
async fn the_internal_routes_need_the_service_token() {
    let github = MockServer::start().await;
    let w = world(&github, true, false);
    for req in [
        Request::get(STATUS_PATH).body(Body::empty()).unwrap(),
        Request::post(SETUPS_PATH)
            .header(header::AUTHORIZATION, "Bearer wrong")
            .body(Body::from("{}"))
            .unwrap(),
    ] {
        assert_eq!(
            call(&w.router, req).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
}

#[tokio::test]
async fn an_app_is_made_only_with_an_app_file_and_none_in_use() {
    let github = MockServer::start().await;
    let no_file = world(&github, false, false);
    assert_eq!(status_of(&no_file).await["can_create"], false);
    assert_eq!(
        start_setup(&no_file, None).await.status(),
        StatusCode::CONFLICT
    );

    let w = world(&github, true, false);
    let s = status_of(&w).await;
    assert_eq!(s["can_create"], true);
    assert!(s["app"].is_null());

    let Some(key) = rsa_key() else { return };
    w.apps
        .set_github(GithubApp::new(1, "hosted", "Iv1", "s", &key));
    assert_eq!(status_of(&w).await["can_create"], false);
    assert_eq!(start_setup(&w, None).await.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_setup_refuses_a_bad_organization_name() {
    let github = MockServer::start().await;
    let w = world(&github, true, false);
    for org in ["-acme", "ac me", "acme--co", "a/b", &"x".repeat(40)] {
        assert_eq!(
            start_setup(&w, Some(org)).await.status(),
            StatusCode::BAD_REQUEST,
            "{org}"
        );
    }
    assert_eq!(
        start_setup(&w, Some("acme-co")).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn the_page_waits_for_the_consoles_binding_and_posts_the_manifest_to_github() {
    let github = MockServer::start().await;
    let w = world(&github, true, false);
    let state = json(start_setup(&w, Some("acme")).await).await["state"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(is_state(&state));

    let page = call(
        &w.router,
        Request::get(format!("{NEW_PATH}?state={state}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(page.status(), StatusCode::OK);
    let csp = page.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        csp.contains(&format!("form-action {}", github.uri())),
        "{csp}"
    );
    let html = text(page).await;
    assert!(html.contains(CONSOLE) && html.contains("locksmith-github-app-binding"));

    // Only the gateway's own page, with the binding, claims it.
    assert_eq!(
        claim_with(&w, CONSOLE, &state, BINDING).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        claim_with(&w, PUBLIC, &state, "wrong").await.status(),
        StatusCode::NOT_FOUND
    );
    let claimed = claim_with(&w, PUBLIC, &state, BINDING).await;
    assert_eq!(claimed.status(), StatusCode::OK);
    let _ = cookie(&claimed);
    let body = json(claimed).await;
    assert_eq!(
        body["action"],
        format!(
            "{}/organizations/acme/settings/apps/new?state={state}",
            github.uri()
        )
    );
    let m: serde_json::Value = serde_json::from_str(body["manifest"].as_str().unwrap()).unwrap();
    assert_eq!(m["redirect_url"], format!("{PUBLIC}{CREATED_PATH}"));
    assert_eq!(
        m["callback_urls"],
        serde_json::json!([format!("{PUBLIC}/oauth/callback")])
    );
    assert_eq!(m["request_oauth_on_install"], true);
    assert_eq!(m["public"], false);
    assert_eq!(m["default_permissions"]["secrets"], "write");
    assert_eq!(m["default_permissions"]["organization_secrets"], "write");
    assert_eq!(m["default_permissions"]["members"], "read");
    assert!(m["name"].as_str().unwrap().len() <= MAX_NAME);

    // Once only.
    assert_eq!(
        claim_with(&w, PUBLIC, &state, BINDING).await.status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn githubs_return_with_the_claiming_browsers_cookie_saves_the_app_and_uses_it() {
    let Some(key) = rsa_key() else { return };
    let github = MockServer::start().await;
    mount_conversion(&github, "c0de42", &key).await;
    let w = world(&github, true, false);
    let state = json(start_setup(&w, None).await).await["state"]
        .as_str()
        .unwrap()
        .to_owned();
    let claimed = claim_with(&w, PUBLIC, &state, BINDING).await;
    let c = cookie(&claimed);
    assert_eq!(
        json(claimed).await["action"],
        format!("{}/settings/apps/new?state={state}", github.uri())
    );

    // Without the cookie (another browser with the state), nothing.
    let other = back_from_github(&w, &state, "c0de42", None).await;
    assert_eq!(other.status(), StatusCode::NOT_FOUND);
    assert!(w.apps.github().is_none());
    // ...and the setup is still there for the browser that claimed it.
    let wrong = back_from_github(&w, &state, "c0de42", Some("not-the-cookie")).await;
    assert_eq!(wrong.status(), StatusCode::NOT_FOUND);
    let done = back_from_github(&w, &state, "c0de42", Some(&c)).await;
    assert_eq!(done.status(), StatusCode::OK);
    assert!(
        done.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    let html = text(done).await;
    assert!(html.contains("GitHub App created") && html.contains("\"ok\":true"));
    assert!(!html.contains("test-only-client-secret"));

    assert_eq!(w.apps.github().unwrap().slug(), "locksmith-acme");
    // Used once.
    let replay = back_from_github(&w, &state, "c0de42", Some(&c)).await;
    assert_eq!(replay.status(), StatusCode::NOT_FOUND);
    let s = status_of(&w).await;
    assert_eq!(s["can_create"], false);
    assert_eq!(s["app"]["slug"], "locksmith-acme");
    assert_eq!(s["app"]["owner"], "acme");
    assert_eq!(s["app"]["source"], "created");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&w.file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // The next start reads the same app from the file.
    let apps = Apps::default();
    let base = Url::parse(&github.uri()).unwrap();
    let setup = Setup::new(Some(w.file.clone()), false).at(base.clone(), base);
    setup.load(&apps).unwrap();
    assert_eq!(apps.github().unwrap().slug(), "locksmith-acme");
    // An app in the environment wins; the file is not read.
    let env_apps = Apps::default();
    Setup::new(Some(PathBuf::from("/nonexistent/x.json")), true)
        .load(&env_apps)
        .unwrap();
    assert!(env_apps.github().is_none());
}

#[tokio::test]
async fn a_bad_code_or_a_refused_conversion_saves_nothing() {
    let github = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/app-manifests/gone/conversions"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&github)
        .await;
    let w = world(&github, true, false);
    for code in ["gone", "bad%2Fcode"] {
        let state = json(start_setup(&w, None).await).await["state"]
            .as_str()
            .unwrap()
            .to_owned();
        let c = cookie(&claim_with(&w, PUBLIC, &state, BINDING).await);
        let resp = back_from_github(&w, &state, code, Some(&c)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{code}");
    }
    assert!(w.apps.github().is_none());
    assert!(!w.file.exists());
}

#[test]
fn an_unreadable_app_file_stops_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("github-app.json");
    std::fs::write(&path, b"{not json").unwrap();
    let apps = Apps::default();
    assert!(Setup::new(Some(path.clone()), false).load(&apps).is_err());
    std::fs::write(
        &path,
        br#"{"app_id":1,"slug":"s","client_id":"c","client_secret":"x","private_key":"not a key","html_url":"h"}"#,
    )
    .unwrap();
    assert!(Setup::new(Some(path), false).load(&apps).is_err());
    assert!(apps.github().is_none());
}

#[tokio::test]
async fn two_setups_that_come_back_together_save_one_app() {
    let Some(key) = rsa_key() else { return };
    let github = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/app-manifests/c0de42/conversions"))
        .respond_with(
            ResponseTemplate::new(201)
                .set_delay(Duration::from_millis(300))
                .set_body_json(serde_json::json!({
                    "id": 4711,
                    "slug": "locksmith-acme",
                    "client_id": "Iv23liAcme",
                    "client_secret": "test-only-client-secret",
                    "pem": key,
                    "html_url": "https://github.com/apps/locksmith-acme",
                })),
        )
        .mount(&github)
        .await;
    let w = world(&github, true, false);
    let mut claimed = Vec::new();
    for _ in 0..2 {
        let state = json(start_setup(&w, None).await).await["state"]
            .as_str()
            .unwrap()
            .to_owned();
        let c = cookie(&claim_with(&w, PUBLIC, &state, BINDING).await);
        claimed.push((state, c));
    }
    let (a, b) = tokio::join!(
        back_from_github(&w, &claimed[0].0, "c0de42", Some(&claimed[0].1)),
        back_from_github(&w, &claimed[1].0, "c0de42", Some(&claimed[1].1)),
    );
    let mut statuses = [a.status(), b.status()];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::BAD_REQUEST]);
    // Only one conversion ran: the second found the app in use.
    assert_eq!(github.received_requests().await.unwrap().len(), 1);
}
