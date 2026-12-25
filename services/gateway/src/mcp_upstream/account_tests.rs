//! A server its users sign in to with OAuth, driven through the gateway router: the agent's user's account is used,
//! renewed when the server turns it down, and asked for when there is none.

use std::collections::HashMap;

use crate::decrypt::BoxFuture;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_envelope::{Binding as SealBinding, SecretKey32, WrapError, WrappedDek};
use wiremock::matchers::{body_string_contains, method, path};

use super::*;
use crate::audit::McpUpstreamReason;
use crate::decrypt::testkit::{Sealed, key};
use crate::decrypt::{ControlPlane, Unwrapper};
use crate::mcp_accounts::McpAccounts;
use crate::mcp_apps::McpApps;
use crate::mcp_upstream::tests::{Answer, send};
use crate::oauth_broker::{App, to_ref};

const ACCOUNT: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000a1);
const TOKENS: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000a2);
const NEXT: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000a3);
const SEAL_KEY: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000a4);
const GOOD: &str = "canary-access-good-0123456789";
const OLD: &str = "canary-access-old-0123456789";
const PATH: &str = "/mcp/upstream/docs";
const CONNECT: &str = r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"connect_account","arguments":{}}}"#;

/// Gives back each sealed value's own data key.
struct Kms(HashMap<Uuid, [u8; 32]>);

impl Unwrapper for Kms {
    fn unwrap_dek<'a>(
        &'a self,
        _wrapped: &'a WrappedDek,
        binding: &'a SealBinding,
    ) -> BoxFuture<'a, Result<SecretKey32, WrapError>> {
        let dek = self.0.get(&Uuid::from_bytes(binding.secret_id)).copied();
        Box::pin(async move {
            dek.map(SecretKey32::from_bytes)
                .ok_or(WrapError::Rejected { status: 500 })
        })
    }
}

/// An upstream that lets only [`GOOD`] in: `401` for every other token, `403` for one named `forbidden`, and
/// `initialize` for a token named `late`.
async fn guarded() -> Upstream {
    async fn guard(req: Request, next: Next) -> Response {
        let sent = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        if sent == format!("Bearer {GOOD}") {
            return next.run(req).await;
        }
        if sent.contains("late") {
            let (parts, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 64 * 1024).await.unwrap();
            if !String::from_utf8_lossy(&raw).contains(r#""method":"tools/"#) {
                return next.run(Request::from_parts(parts, Body::from(raw))).await;
            }
        }
        let status = if sent.contains("forbidden") { 403 } else { 401 };
        Response::builder()
            .status(status)
            .header("www-authenticate", r#"Bearer error="invalid_token""#)
            .body(Body::empty())
            .unwrap()
    }
    let seen = Seen::default();
    let service = StreamableHttpService::new(
        || Ok(FakeUpstream),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default().with_legacy_session_mode(true),
    );
    let app = Router::new()
        .route_service("/mcp", service)
        .layer(middleware::from_fn(guard))
        .layer(middleware::from_fn_with_state(seen.clone(), record));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Upstream {
        url: format!("http://{addr}/mcp"),
        seen,
    }
}

struct Setup {
    app: Router,
    cp: MockServer,
    up: Upstream,
    audit: Arc<MemoryAudit>,
    /// The agent's token and open session.
    bearer: String,
    session: String,
}

fn token_set(access: &str, refresh: Option<&str>, expires_at: i64) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "access_token": access, "refresh_token": refresh, "expires_at": expires_at,
    }))
    .unwrap()
}

const LATER: i64 = 99_999_999_999;

async fn mount(cp: &MockServer, verb: &str, at: String, answer: ResponseTemplate) {
    Mock::given(method(verb))
        .and(path(at))
        .respond_with(answer)
        .mount(cp)
        .await;
}

fn account_path() -> String {
    format!("/internal/v1/gateway/mcp-servers/{SERVER_ID}/agents/{AGENT}/account")
}

/// The gateway over one OAuth server, `docs`. `set`: the account's stored token set; without one the control plane
/// answers the account lookup with `status`.
async fn setup(status: &str, set: Option<Vec<u8>>) -> Setup {
    setup_with(status, set, None).await
}

/// `own_app`: the account signed in with the install's own app at the vendor (`c-1`), and the install now has this one.
async fn setup_with(status: &str, set: Option<Vec<u8>>, own_app: Option<&str>) -> Setup {
    let (cp, up) = (MockServer::start().await, guarded().await);
    decisions(&cp, true, "allow").await;
    let mut deks = HashMap::new();
    let mut sealed: Vec<(Uuid, Sealed)> = vec![(
        NEXT,
        seal(ORG, NEXT, 1, &token_set(GOOD, Some("r2"), LATER)),
    )];
    if let Some(set) = &set {
        sealed.push((TOKENS, seal(ORG, TOKENS, 1, set)));
    }
    for (id, s) in &sealed {
        deks.insert(*id, s.dek);
        mount(
            &cp,
            "GET",
            format!("/internal/v1/secrets/{id}/versions/1/material"),
            ResponseTemplate::new(200).set_body_json(s.json(*id, 1)),
        )
        .await;
    }
    // The workspace's own key, which refreshed token sets are sealed to.
    let own = seal(ORG, ORG, 0, b"unused");
    deks.insert(ORG, own.dek);
    mount(
        &cp,
        "GET",
        format!("/internal/v1/environments/{ORG}/reseal-key"),
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "key_id": SEAL_KEY, "environment_id": ORG,
            "wrap_key_id": key().to_string(), "wrapped_key": B64.encode(&own.wrapped),
        })),
    )
    .await;
    let account = set.map(|_| {
        serde_json::json!({
            "account_id": ACCOUNT, "credential_id": TOKENS,
            "client": {
                "issuer": cp.uri(), "authorization_endpoint": format!("{}/authorize", cp.uri()),
                "token_endpoint": format!("{}/token", cp.uri()), "client_id": "c-1",
                "token_auth": if own_app.is_some() { "post" } else { "none" },
                "install_app": own_app.is_some(),
                "secret_credential_id": null, "scope": null, "resource": up.url, "iss_required": false,
                "redirect_uri": "https://gw.example/oauth/callback", "manual": false,
            },
        })
    });
    mount(
        &cp,
        "GET",
        account_path(),
        ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({ "status": status, "account": account })),
    )
    .await;
    mount(
        &cp,
        "POST",
        format!("/internal/v1/mcp-accounts/{ACCOUNT}/oauth-refresh"),
        ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({ "status": "granted", "environment_id": ORG })),
    )
    .await;
    for (verb, what) in [("PUT", "oauth-credential"), ("POST", "sign-in-ended")] {
        mount(
            &cp,
            verb,
            format!("/internal/v1/mcp-accounts/{ACCOUNT}/{what}"),
            ResponseTemplate::new(204),
        )
        .await;
    }

    let audit = Arc::new(MemoryAudit::default());
    let mut apps = McpApps::default();
    if let Some(id) = own_app {
        let app = App {
            client_id: id.to_owned(),
            client_secret: "canary-own-secret".to_owned().into(),
        };
        apps = apps.with(&up.url, &cp.uri(), app);
    }
    let app = accounts_app(&up, &cp, deks, audit.clone(), apps);
    let bearer = format!("Bearer {}", agent_token(600));
    let session = open_session(&app, &bearer).await.session().unwrap();
    Setup {
        app,
        cp,
        up,
        audit,
        bearer,
        session,
    }
}

fn accounts_app(
    up: &Upstream,
    cp: &MockServer,
    deks: HashMap<Uuid, [u8; 32]>,
    audit: Arc<MemoryAudit>,
    apps: McpApps,
) -> Router {
    let auth = Arc::new(AgentAuth::new(
        ORG,
        Arc::new(StubJwks::with(vec![signer().jwk().clone()])),
        JwksSettings::default(),
    ));
    let mut server = binding(&up.url, "Authorization", "Bearer {secret}", true);
    server.name = "docs".to_owned();
    (server.secret_id, server.header, server.template) = (None, None, None);
    server.server_id = Some(SERVER_ID);
    server.oauth = true;
    assert_eq!(server.validate(), Ok(()));
    let bindings = Bindings {
        org_id: ORG,
        bindings: Vec::new(),
        aws_bindings: Vec::new(),
        gcp_bindings: Vec::new(),
        ssh_bindings: Vec::new(),
        pg: Vec::new(),
        git_bindings: Vec::new(),
        mcp_upstreams: vec![server],
    };
    let control_plane =
        Arc::new(ControlPlane::new(cp.uri().parse().unwrap(), ORG, "s".repeat(32).into()).unwrap());
    let policy = Arc::new(crate::mcp_upstream::rules::RulesToolPolicy::new(
        control_plane.clone(),
        &bindings.mcp_upstreams,
    ));
    let kms: Arc<dyn Unwrapper> = Arc::new(Kms(deks));
    let decryptor = Decryptor::new(
        ORG,
        control_plane.clone(),
        kms.clone(),
        Arc::new(DekCache::new(CacheSettings::default())),
    );
    let http =
        crate::http_client::build(Duration::from_secs(2), Duration::from_secs(5), None).unwrap();
    let relay = Relay::new(
        auth.clone(),
        Arc::new(StubGrants::default()),
        bindings,
        decryptor.clone(),
        Arc::new(StubResolver::default()),
        audit,
        RelayOptions::default(),
    )
    .with_mcp_accounts(Arc::new(McpAccounts::new(
        ORG,
        control_plane,
        kms,
        decryptor,
        http,
        Arc::new(apps),
    )));
    crate::app::build(
        AppState::new(Arc::new(ReadyFlag::new(true)))
            .with_relay(Arc::new(relay))
            .with_mcp(McpEndpoint::new(auth, &[HOST.to_owned()]))
            .with_tool_policy(policy)
            .with_elicitation(Arc::new(crate::mcp_upstream::elicit::Elicitation::new(
                crate::mcp_upstream::elicit::Sealer::ephemeral(),
                Some("https://console.example".parse().unwrap()),
            ))),
    )
}

impl Setup {
    async fn ask(&self, body: &str) -> Answer {
        let a = send(
            &self.app,
            PATH,
            Some(&self.bearer),
            HOST,
            Some(&self.session),
            body,
        )
        .await;
        assert!(!a.text.contains("canary"), "no token reaches the agent");
        a
    }

    async fn tools(&self) -> Vec<String> {
        let a = self.ask(LIST).await;
        a.message()["result"]["tools"]
            .as_array()
            .unwrap_or_else(|| panic!("{}", a.text))
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_owned())
            .collect()
    }

    /// The bodies the control plane (and token endpoint) got at `at`.
    async fn sent(&self, at: &str) -> Vec<String> {
        self.cp
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path().ends_with(at))
            .map(|r| String::from_utf8_lossy(&r.body).into_owned())
            .collect()
    }

    async fn token_answers(&self, status: u16, body: Value) {
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("grant_type=refresh_token"))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(&self.cp)
            .await;
    }
}

#[tokio::test]
async fn an_agent_calls_with_its_users_account() {
    let s = setup("connected", Some(token_set(GOOD, Some("r1"), LATER))).await;
    assert_eq!(s.tools().await, ["echo"]);
    let call = s.ask(CALL_ECHO).await;
    assert!(call.text.contains("echoed"), "{}", call.text);
    for h in s.up.seen.hits() {
        assert_eq!(h.headers["authorization"], format!("Bearer {GOOD}"));
    }
    assert_eq!(s.sent("/account").await.len(), 1, "remembered for a moment");
    assert!(s.sent("/token").await.is_empty());
}

#[tokio::test]
async fn a_token_the_server_turns_down_is_renewed_and_the_call_goes_through() {
    let s = setup("connected", Some(token_set(OLD, Some("canary-r1"), LATER))).await;
    s.token_answers(
        200,
        serde_json::json!({ "access_token": GOOD, "refresh_token": "canary-r2", "expires_in": 3600 }),
    )
    .await;
    assert_eq!(s.tools().await, ["echo"]);
    let asked = s.sent("/token").await;
    assert_eq!(asked.len(), 1);
    assert!(asked[0].contains("refresh_token=canary-r1"));
    assert!(asked[0].contains("client_id=c-1") && asked[0].contains("resource=http"));
    let stored = s.sent("/oauth-credential").await;
    assert_eq!(stored.len(), 1);
    assert!(stored[0].contains(&to_ref(TOKENS)) && !stored[0].contains("canary"));
    assert!(s.sent("/sign-in-ended").await.is_empty());
}

#[tokio::test]
async fn a_token_turned_down_only_after_initialize_is_renewed_too() {
    let late = token_set("canary-late-0123456789", Some("r1"), LATER);
    let s = setup("connected", Some(late.clone())).await;
    s.token_answers(
        200,
        serde_json::json!({ "access_token": GOOD, "refresh_token": "r2", "expires_in": 3600 }),
    )
    .await;
    assert_eq!(s.tools().await, ["echo"]);
    assert_eq!(s.sent("/token").await.len(), 1);

    let s = setup("connected", Some(late)).await;
    s.token_answers(400, serde_json::json!({ "error": "invalid_grant" }))
        .await;
    assert_eq!(s.tools().await, ["connect_account"]);
    assert_eq!(s.sent("/sign-in-ended").await.len(), 1);
}

#[tokio::test]
async fn another_run_that_renewed_first_gives_its_token() {
    let s = setup("connected", Some(token_set(OLD, Some("r1"), LATER))).await;
    Mock::given(method("POST"))
        .and(path(format!(
            "/internal/v1/mcp-accounts/{ACCOUNT}/oauth-refresh"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({ "status": "replaced", "credential_ref": to_ref(NEXT) }),
        ))
        .with_priority(1)
        .mount(&s.cp)
        .await;
    assert_eq!(s.tools().await, ["echo"]);
    assert!(s.sent("/token").await.is_empty(), "refreshed by the other");
}

#[tokio::test]
async fn an_ended_sign_in_is_reported_and_the_agent_told_where_to_sign_in_again() {
    let s = setup("connected", Some(token_set(OLD, Some("r1"), LATER))).await;
    s.token_answers(400, serde_json::json!({ "error": "invalid_client" }))
        .await;
    assert_eq!(s.tools().await, ["connect_account"]);
    let ended = s.sent("/sign-in-ended").await;
    assert_eq!(
        serde_json::from_str::<Value>(&ended[0]).unwrap(),
        serde_json::json!({ "credential_ref": to_ref(TOKENS), "client_refused": true })
    );
    let call = s.ask(CALL_ECHO).await;
    assert_eq!(call.message()["error"]["message"], "sign_in_needed");
    // One user's sign-in says nothing about the server.
    assert!(s.sent("/link").await.is_empty());

    // Without a refresh token there is nothing to renew with.
    let s = setup("connected", Some(token_set(OLD, None, LATER))).await;
    assert_eq!(s.tools().await, ["connect_account"]);
    assert_eq!(s.sent("/sign-in-ended").await.len(), 1);
    // A fresh token that is refused too ends it as well.
    let s = setup("connected", Some(token_set(OLD, Some("r1"), LATER))).await;
    s.token_answers(200, serde_json::json!({ "access_token": OLD }))
        .await;
    assert_eq!(s.tools().await, ["connect_account"]);
    assert_eq!(s.sent("/sign-in-ended").await.len(), 1);
}

#[tokio::test]
async fn the_installs_own_app_renews_with_the_gateways_secret_and_ends_only_when_replaced() {
    let old = || Some(token_set(OLD, Some("r1"), LATER));
    let s = setup_with("connected", old(), Some("c-1")).await;
    s.token_answers(
        200,
        serde_json::json!({ "access_token": GOOD, "refresh_token": "r2" }),
    )
    .await;
    assert_ne!(s.tools().await, ["connect_account"]);
    let asked = s.sent("/token").await;
    assert_eq!(asked.len(), 1);
    assert!(
        asked[0].contains("client_id=c-1") && asked[0].contains("client_secret=canary-own-secret")
    );

    // Another app took its place: a token that works goes on working...
    let good = token_set(GOOD, Some("r1"), LATER);
    let s = setup_with("connected", Some(good), Some("c-2")).await;
    assert_ne!(s.tools().await, ["connect_account"]);
    assert!(s.sent("/sign-in-ended").await.is_empty());
    // ...and one that ended takes a new sign-in. The old client is sent no secret of the new app.
    let s = setup_with("connected", old(), Some("c-2")).await;
    assert_eq!(s.tools().await, ["connect_account"]);
    assert!(s.sent("/token").await.is_empty());
    let ended = s.sent("/sign-in-ended").await;
    assert_eq!(
        serde_json::from_str::<Value>(&ended[0]).unwrap()["client_refused"],
        true
    );
}

#[tokio::test]
async fn trouble_that_passes_does_not_end_the_sign_in() {
    // The last is a proxy's or a firewall's answer, not the provider's.
    for (status, body) in [
        (503, serde_json::json!({})),
        (403, serde_json::json!({ "error": "forbidden" })),
    ] {
        let s = setup("connected", Some(token_set(OLD, Some("r1"), LATER))).await;
        s.token_answers(status, body).await;
        let list = s.ask(LIST).await;
        assert_eq!(list.message()["error"]["message"], "sign_in_unavailable");
        assert!(s.sent("/sign-in-ended").await.is_empty(), "{status}");
    }

    // The install's own app with a wrong secret: whoever runs the install puts it right, and no user signs in again.
    for (status, error) in [
        (200, "incorrect_client_credentials"),
        (401, "invalid_client"),
    ] {
        let set = token_set(OLD, Some("r1"), LATER);
        let s = setup_with("connected", Some(set), Some("c-1")).await;
        s.token_answers(status, serde_json::json!({ "error": error }))
            .await;
        let list = s.ask(LIST).await;
        assert_eq!(list.message()["error"]["message"], "sign_in_unavailable");
        assert!(!s.sent("/token").await.is_empty());
        assert!(s.sent("/sign-in-ended").await.is_empty(), "{error}");
    }

    // A `403` is about what the account may do there: signing in again would not help.
    let set = token_set("canary-forbidden-0123456789", Some("r1"), LATER);
    let s = setup("connected", Some(set)).await;
    let list = s.ask(LIST).await;
    assert_eq!(list.message()["error"]["message"], "upstream_unauthorized");
    assert!(s.sent("/token").await.is_empty());
    assert!(s.sent("/sign-in-ended").await.is_empty());
}

#[tokio::test]
async fn a_user_without_an_account_gets_the_page_to_connect_one() {
    for (status, slug) in [
        ("not_connected", "account_not_connected"),
        ("needs_sign_in", "sign_in_needed"),
    ] {
        let s = setup(status, None).await;
        assert_eq!(s.tools().await, ["connect_account"]);
        let link = format!("https://console.example/#/access/mcp-servers/{SERVER_ID}/accounts");
        let told = s.ask(CONNECT).await;
        assert!(told.text.contains(&link), "{}", told.text);
        let call = s.ask(CALL_ECHO).await.message();
        assert_eq!(call["error"]["message"], slug);
        assert_eq!(call["error"]["data"]["link"], link);
        assert!(s.up.seen.hits().is_empty(), "the server is never asked");
        let events = s.audit.mcp_upstream();
        assert_eq!(events.len(), 1, "the refused call only");
        assert_eq!(
            events[0].1.reason,
            Some(McpUpstreamReason::Hop(HopError::SignInNeeded))
        );
    }

    // An agent that belongs to no user has nobody to ask.
    let s = setup("no_user", None).await;
    assert!(s.tools().await.is_empty());
    let call = s.ask(CONNECT).await.message();
    assert_eq!(call["error"]["message"], "agent_has_no_user");
    assert!(s.up.seen.hits().is_empty());
}

#[tokio::test]
async fn without_the_account_parts_the_server_is_never_called() {
    let up = guarded().await;
    let (decryptor, _) = decryptor();
    let resolver = StubResolver::default();
    let deps = HopDeps {
        decryptor: &decryptor,
        resolver: &resolver,
        internal_hosts: &NO_INTERNAL,
        connect_timeout: Duration::from_secs(5),
        sign_in: None,
    };
    let mut b = binding(&up.url, "Authorization", "Bearer {secret}", true);
    (b.secret_id, b.header, b.template) = (None, None, None);
    b.oauth = true;
    assert_eq!(
        b.validate(),
        Err("secret_id"),
        "never a config-file upstream"
    );
    let e = list_tools(&deps, &b, ME, None).await.unwrap_err();
    assert_eq!(e, HopError::SignInUnavailable);
    assert!(up.seen.hits().is_empty());
}
