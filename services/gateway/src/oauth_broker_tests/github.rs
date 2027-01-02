//! GitHub App installs.

use super::*;

// --- GitHub App installs (github_app.rs) ---

const INSTALLATION: u64 = 4242;

const APP_ID: u64 = 777;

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

fn github_app(server: &MockServer, key: &str) -> GithubApp {
    let base = Url::parse(&server.uri()).unwrap();
    GithubApp::new(
        APP_ID,
        "locksmith-test",
        "Iv1.client",
        "test-only-app-secret",
        key,
    )
    .at(base.clone(), base)
}

fn github_broker(server: &MockServer, dek: [u8; 32], key: &str) -> Router {
    router(BrokerState {
        control_plane: cp(server),
        unwrapper: Arc::new(testkit::FakeKms {
            dek: Some(dek),
            calls: Default::default(),
        }),
        apps: Arc::new(Apps::default().with_github(github_app(server, key))),
        public_url: Some(Url::parse("https://gw.example").unwrap()),
        console_url: Some(Url::parse("https://console.example/app").unwrap()),
        fixed_org: None,
        manifests: Arc::new(|id: &str| ls_providers::registry::find(id)),
        http: test_http(),
        local_test_provider: true,
    })
}

#[test]
fn the_github_app_is_all_or_nothing_from_the_environment() {
    let Some(key) = rsa_key() else {
        return;
    };
    let one_line = key.replace('\n', "\\n");
    let env = |pairs: &[(&str, &str)]| {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect();
        move |k: &str| pairs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    };
    assert!(GithubApp::from_lookup(env(&[])).unwrap().is_none());
    let full = [
        ("LOCKSMITH_GITHUB_APP_ID", "777"),
        ("LOCKSMITH_GITHUB_APP_SLUG", "locksmith-dev"),
        ("LOCKSMITH_GITHUB_APP_CLIENT_ID", "Iv1.client"),
        ("LOCKSMITH_GITHUB_APP_CLIENT_SECRET", "test-only-app-secret"),
        ("LOCKSMITH_GITHUB_APP_PRIVATE_KEY", one_line.as_str()),
    ];
    let app = GithubApp::from_lookup(env(&full)).unwrap().unwrap();
    assert!(
        app.install_url("st")
            .unwrap()
            .starts_with("https://github.com/apps/locksmith-dev/installations/new?state=st")
    );
    assert_eq!(
        GithubApp::from_lookup(env(&full[..4])).err().as_deref(),
        Some("LOCKSMITH_GITHUB_APP_PRIVATE_KEY")
    );
    let mut bad = full;
    bad[0].1 = "seven";
    assert_eq!(
        GithubApp::from_lookup(env(&bad)).err().as_deref(),
        Some("LOCKSMITH_GITHUB_APP_ID")
    );
    let mut bad = full;
    bad[4].1 = "not a key";
    assert_eq!(
        GithubApp::from_lookup(env(&bad)).err().as_deref(),
        Some("LOCKSMITH_GITHUB_APP_PRIVATE_KEY")
    );
    let mut bad = full;
    bad[1].1 = "../evil";
    assert_eq!(
        GithubApp::from_lookup(env(&bad)).err().as_deref(),
        Some("LOCKSMITH_GITHUB_APP_SLUG")
    );
    // The app makes `github` one of the gateway's sign-ins.
    let apps = Apps::from_lookup(env(&full)).unwrap();
    assert_eq!(apps.ids(), vec!["github".to_owned()]);
}

#[tokio::test]
async fn a_github_flow_sends_the_browser_to_install_the_app_with_the_state() {
    let Some(key) = rsa_key() else {
        return;
    };
    let server = MockServer::start().await;
    let s = state_of(ORG);
    Mock::given(method("POST"))
        .and(path("/internal/v1/oauth-flows/start"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "flow_id": FLOW,
            "provider": "github",
            "code_challenge": "unused-by-github",
        })))
        .mount(&server)
        .await;
    let app = github_broker(&server, [1; 32], &key);
    let resp = open_with(
        &app,
        Some("https://gw.example"),
        serde_json::json!({ "state": s, "binding": "b" }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(set_cookie(&resp).starts_with("__Host-ls_oauth_"));
    let v: serde_json::Value = serde_json::from_str(&text(resp).await).unwrap();
    let to = Url::parse(v["location"].as_str().unwrap()).unwrap();
    assert_eq!(to.path(), "/apps/locksmith-test/installations/new");
    let q: BTreeMap<String, String> = to.query_pairs().into_owned().collect();
    assert_eq!(q, BTreeMap::from([("state".to_owned(), s)]));
}

async fn mount_github_exchange(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/internal/v1/oauth-flows/exchange"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "flow_id": FLOW,
            "provider": "github",
            "environment_id": ENV,
            "code_verifier": "unused",
        })))
        .mount(server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("/internal/v1/oauth-flows/{FLOW}")))
        .respond_with(ResponseTemplate::new(204))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .and(body_string_contains("client_id=Iv1.client"))
        .and(body_string_contains("client_secret=test-only-app-secret"))
        .and(body_string_contains("code=code-123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "canary-user-token",
            "token_type": "bearer",
        })))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "error": "bad_verification_code" })),
        )
        .mount(server)
        .await;
    // The user reaches this app's installations 4242 (on acme, which they own), 6161 (on their own account), 7171 (on
    // beta, where they are a member only), 8181 (on another user's account) and another app's 5151.
    Mock::given(method("GET"))
        .and(path("/user/installations"))
        .and(has_header("authorization", "Bearer canary-user-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total_count": 5,
            "installations": [
                { "id": 5151, "app_id": 1, "account": { "login": "acme", "type": "Organization" } },
                { "id": INSTALLATION, "app_id": APP_ID, "account": { "login": "acme", "type": "Organization" } },
                { "id": 6161, "app_id": APP_ID, "account": { "login": "Octo-Cat", "type": "User" } },
                { "id": 7171, "app_id": APP_ID, "account": { "login": "beta", "type": "Organization" } },
                { "id": 8181, "app_id": APP_ID, "account": { "login": "someone-else", "type": "User" } },
            ],
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "login": "octo-cat" })),
        )
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/memberships/orgs/acme"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "state": "active", "role": "admin" })),
        )
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/memberships/orgs/beta"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "state": "active", "role": "member" })),
        )
        .mount(server)
        .await;
}

/// The body of the flow's finish, as the control plane got it.
async fn finished(server: &MockServer) -> serde_json::Value {
    let put = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.method.as_str() == "PUT")
        .unwrap();
    serde_json::from_slice(&put.body).unwrap()
}

#[tokio::test]
async fn an_install_keeps_an_installation_of_this_app_on_an_organization_the_user_owns() {
    let Some(key) = rsa_key() else {
        return;
    };
    let server = MockServer::start().await;
    let sealed = testkit::seal(ORG, ENV, 0, b"unused");
    mount_github_exchange(&server).await;
    mount_seal_key(&server, &sealed).await;
    let app = github_broker(&server, sealed.dek, &key);
    let s = state_of(ORG);
    let resp = come_back(
        &app,
        &format!("{CALLBACK_PATH}?state={s}&code=code-123&installation_id={INSTALLATION}&setup_action=install"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(!text(resp).await.contains("canary"));
    let body = finished(&server).await;
    assert!(!body.to_string().contains("canary"));
    let set = &body["token_set"];
    let credential: Uuid = set["credential_id"].as_str().unwrap().parse().unwrap();
    let ciphertext = B64.decode(set["ciphertext"].as_str().unwrap()).unwrap();
    let wrapped = B64.decode(set["wrapped_dek"].as_str().unwrap()).unwrap();
    let value = open(&sealed, credential, &ciphertext, &wrapped);
    assert_eq!(github_app::installation_of(&value), Some(INSTALLATION));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&value).unwrap(),
        serde_json::json!({ "github_installation_id": INSTALLATION })
    );
}

#[tokio::test]
async fn an_install_on_the_users_own_account_is_kept() {
    let Some(key) = rsa_key() else {
        return;
    };
    let server = MockServer::start().await;
    let sealed = testkit::seal(ORG, ENV, 0, b"unused");
    mount_github_exchange(&server).await;
    mount_seal_key(&server, &sealed).await;
    let app = github_broker(&server, sealed.dek, &key);
    let s = state_of(ORG);
    let resp = come_back(
        &app,
        &format!(
            "{CALLBACK_PATH}?state={s}&code=code-123&installation_id=6161&setup_action=install"
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(finished(&server).await.get("token_set").is_some());
}

#[tokio::test]
async fn an_installation_the_user_cannot_reach_or_administer_another_apps_a_bad_code_or_a_request_keep_nothing()
 {
    let Some(key) = rsa_key() else {
        return;
    };
    for (query, reason) in [
        (
            "code=code-123&installation_id=9999&setup_action=install",
            "not_installed",
        ),
        (
            "code=code-123&installation_id=5151&setup_action=install",
            "not_this_app",
        ),
        // A member of the organization who can reach the installation, and an installation on another user's account.
        (
            "code=code-123&installation_id=7171&setup_action=install",
            "not_admin",
        ),
        (
            "code=code-123&installation_id=8181&setup_action=install",
            "not_admin",
        ),
        (
            "code=stolen&installation_id=4242&setup_action=install",
            "exchange",
        ),
        ("code=code-123&setup_action=request", "requested"),
        (
            "code=code-123&installation_id=x&setup_action=install",
            "provider_error",
        ),
    ] {
        let server = MockServer::start().await;
        let sealed = testkit::seal(ORG, ENV, 0, b"unused");
        mount_github_exchange(&server).await;
        mount_seal_key(&server, &sealed).await;
        let app = github_broker(&server, sealed.dek, &key);
        let s = state_of(ORG);
        let resp = come_back(&app, &format!("{CALLBACK_PATH}?state={s}&{query}")).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{query}");
        assert_eq!(
            finished(&server).await,
            serde_json::json!({ "reason": reason }),
            "{query}"
        );
    }
}

#[tokio::test]
async fn an_installation_token_is_minted_with_the_apps_key_and_kept() {
    let Some(key) = rsa_key() else {
        return;
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!(
            "/app/installations/{INSTALLATION}/access_tokens"
        )))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "token": "ghs_test_only_installation",
            "expires_at": "2099-01-01T00:00:00Z",
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/app/installations/1/access_tokens"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    let app = github_app(&server, &key);
    let http = test_http();
    for _ in 0..2 {
        let t = app.installation_token(&http, INSTALLATION).await.unwrap();
        assert_eq!(t.as_str(), "ghs_test_only_installation");
    }
    // An uninstalled app's installation reads as a refused sign-in.
    assert_eq!(app.installation_token(&http, 1).await.err(), Some("auth"));
    // Signed as the app: an RS256 JWT whose issuer is the app's id.
    let req = server.received_requests().await.unwrap().remove(0);
    let auth = req.headers["authorization"].to_str().unwrap();
    let jwt = auth.strip_prefix("Bearer ").unwrap();
    let claims: serde_json::Value =
        serde_json::from_slice(&B64URL.decode(jwt.split('.').nth(1).unwrap()).unwrap()).unwrap();
    assert_eq!(claims["iss"], APP_ID);
}
