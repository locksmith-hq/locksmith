//! Signing in to MCP servers with OAuth (`/v1/mcp-servers/oauth-flows`, `/v1/mcp-servers/{id}/accounts`): each user's
//! own accounts, and what the gateway is told of them.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::mcp::{
    FakeCheck, Org, RowAccess, SERVERS, TOKEN, agent, as_in, custom, gateway, group_of, kinds,
    member, open_server, problem, rule, rules_uri, workspace,
};
use common::people::World;
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::db::sql;
use ls_control_plane::oauth_apps::FixedOAuthApps;
use secrecy::SecretString;
use serde_json::{Value, json};
use uuid::Uuid;

#[path = "mcp_oauth/accounts.rs"]
mod accounts;

const URL: &str = "https://mcp.example.com/mcp";
const FLOWS: &str = "/v1/mcp-servers/oauth-flows";

fn blob(alg: u8, key: Uuid, len: usize) -> String {
    use base64::Engine as _;
    let mut b = vec![0x4c, 0x53, 1, alg];
    b.extend_from_slice(key.as_bytes());
    b.resize(len, 0xab);
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// The workspace, its seal key and the check the test drives.
struct Setup {
    w: World,
    org: Org,
    key: Uuid,
    check: Arc<FakeCheck>,
}

async fn world_with(check: &Arc<FakeCheck>, providers: &[&str]) -> World {
    let check = check.clone();
    let providers = providers.iter().map(|p| (*p).to_owned()).collect();
    World::start_with(move |s| {
        s.with_service_token(ServiceToken::new(SecretString::from(TOKEN)))
            .with_project_access(Arc::new(RowAccess))
            .with_mcp_check(check)
            .with_oauth_apps(Arc::new(FixedOAuthApps {
                providers,
                public: "https://gw.example".into(),
            }))
    })
    .await
}

async fn setup(name: &str) -> Setup {
    let check = Arc::new(FakeCheck::default());
    check.lists(&["search"]);
    let w = world_with(&check, &["github", "mcp"]).await;
    let org = workspace(&w, name).await;
    let key = seal_key(&w, org.id).await;
    Setup { w, org, key, check }
}

/// The workspace's own seal key, as the gateway would have made it.
async fn seal_key(w: &World, org: Uuid) -> Uuid {
    let mut c = w.pg.admin().await;
    sql::query_scalar(
        "INSERT INTO environment_seal_keys (org_id, public_key, wrapped_private_key, wrap_key_id, signature, \
             signing_key_id) \
         VALUES ($1, decode(repeat('01', 1216), 'hex'), decode(repeat('02', 120), 'hex'), 'gateway:v1', \
             decode(repeat('03', 3373), 'hex'), 'core:v1') RETURNING id",
    )
    .bind(org)
    .fetch_one(&mut c)
    .await
    .unwrap()
}

fn registered(secret: Option<Value>) -> Value {
    json!({
        "source": "registered",
        "issuer": "https://auth.example.com",
        "authorization_endpoint": "https://auth.example.com/authorize",
        "token_endpoint": "https://auth.example.com/token",
        "client_id": "client-1",
        "token_auth": if secret.is_some() { "basic" } else { "none" },
        "secret": secret,
        "scope": "read",
        "resource": URL,
        "iss_required": true,
        "redirect_uri": "https://gw.example/oauth/callback",
    })
}

impl Setup {
    fn sealed(&self, id: Uuid) -> Value {
        json!({
            "credential_id": id,
            "key_id": self.key,
            "ciphertext": blob(1, Uuid::from_u128(0xd0d1), 96),
            "wrapped_dek": blob(4, self.key, 1188),
        })
    }

    /// The popup opens: what the gateway is told, and the flow's internal id.
    async fn open(&self, started: &Value) -> (Uuid, Value) {
        let url = url::Url::parse(started["start_url"].as_str().unwrap()).unwrap();
        let state = url.query_pairs().find(|(k, _)| k == "state").unwrap().1;
        let told = gateway(&self.w, self.org.id)
            .post(
                "/internal/v1/oauth-flows/start",
                json!({ "state": state, "binding": started["binding"] }),
            )
            .await
            .expect(StatusCode::OK)
            .body;
        let id = told["flow_id"].as_str().unwrap().parse().unwrap();
        (id, told)
    }

    async fn register(&self, flow: Uuid, client: Value) {
        gateway(&self.w, self.org.id)
            .put(
                &format!("/internal/v1/oauth-flows/{flow}/mcp-client"),
                client,
            )
            .await
            .expect(StatusCode::NO_CONTENT);
    }

    /// The vendor sends the user back and the gateway stores the token set.
    async fn come_back(&self, started: &Value, flow: Uuid) -> Uuid {
        let url = url::Url::parse(started["start_url"].as_str().unwrap()).unwrap();
        let state = url.query_pairs().find(|(k, _)| k == "state").unwrap().1;
        let told = gateway(&self.w, self.org.id)
            .post(
                "/internal/v1/oauth-flows/exchange",
                json!({ "state": state }),
            )
            .await
            .expect(StatusCode::OK)
            .body;
        assert_eq!(told["mcp"]["client"]["client_id"], "client-1", "{told}");
        let credential = Uuid::now_v7();
        gateway(&self.w, self.org.id)
            .put(
                &format!("/internal/v1/oauth-flows/{flow}"),
                json!({ "token_set": self.sealed(credential) }),
            )
            .await
            .expect(StatusCode::NO_CONTENT);
        credential
    }

    /// `who` signs in to a server being added; the flow's public id and the token set.
    async fn sign_in(&self, who: &str) -> (String, Uuid) {
        let started = as_in(&self.w, who, self.org.id)
            .post(FLOWS, json!({ "url": URL }))
            .await
            .expect(StatusCode::CREATED)
            .body;
        let (flow, told) = self.open(&started).await;
        assert_eq!(told["mcp"]["url"], URL);
        assert_eq!(told["mcp"]["client"], Value::Null);
        self.register(flow, registered(None)).await;
        let credential = self.come_back(&started, flow).await;
        (started["id"].as_str().unwrap().to_owned(), credential)
    }

    /// Olga signs in and saves the server.
    async fn server(&self) -> Uuid {
        let (flow, _) = self.sign_in("olga").await;
        let made = as_in(&self.w, "olga", self.org.id)
            .post(SERVERS, oauth_server("notes", &flow))
            .await
            .expect(StatusCode::CREATED)
            .body;
        assert_eq!(made["auth"], "oauth");
        assert_eq!(made["my_sign_in"], "connected");
        assert_eq!(made["secret_id"], Value::Null);
        self.w.internal_id(made["id"].as_str().unwrap()).await
    }

    /// Olga lets everyone's agents use what the server only reads.
    async fn open_to_everyone(&self, server: Uuid) {
        rule(&self.w, self.org.id, server, everyone_reads()).await;
    }

    async fn start_account(&self, who: &str, server: Uuid, body: Value) -> Value {
        as_in(&self.w, who, self.org.id)
            .post(&format!("{SERVERS}/{server}/accounts/oauth-flows"), body)
            .await
            .expect(StatusCode::CREATED)
            .body
    }

    /// `who` adds an account at a saved server, whose client is known.
    async fn add_account(&self, who: &str, server: Uuid, body: Value) -> Uuid {
        let started = self.start_account(who, server, body).await;
        let (flow, told) = self.open(&started).await;
        assert_eq!(told["mcp"]["client"]["issuer"], "https://auth.example.com");
        self.come_back(&started, flow).await
    }

    async fn accounts(&self, who: &str, server: Uuid) -> Value {
        as_in(&self.w, who, self.org.id)
            .get(&format!("{SERVERS}/{server}/accounts"))
            .await
            .expect(StatusCode::OK)
            .body
    }

    async fn agent_account(&self, server: Uuid, agent: Uuid) -> Value {
        gateway(&self.w, self.org.id)
            .get(&format!(
                "/internal/v1/gateway/mcp-servers/{server}/agents/{agent}/account"
            ))
            .await
            .expect(StatusCode::OK)
            .body
    }

    async fn kept(&self, credential: Uuid) -> bool {
        let mut c = self.w.pg.admin().await;
        sql::query_scalar("SELECT EXISTS (SELECT 1 FROM integration_credentials WHERE id = $1)")
            .bind(credential)
            .fetch_one(&mut c)
            .await
            .unwrap()
    }

    async fn material(&self, credential: Uuid) -> StatusCode {
        gateway(&self.w, self.org.id)
            .get(&format!(
                "/internal/v1/secrets/{credential}/versions/1/material"
            ))
            .await
            .status
    }
}

fn oauth_server(slug: &str, flow: &str) -> Value {
    json!({
        "slug": slug, "display_name": "Notes", "url": URL,
        "credential": { "auth": "oauth", "flow_id": flow },
    })
}

fn everyone_reads() -> Value {
    json!({ "subject_kind": "everyone", "tools": "risk", "risk_max": "read", "effect": "allow" })
}

fn names(list: &Value) -> Vec<(&str, bool)> {
    list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["name"].as_str().unwrap(),
                a["is_default"].as_bool().unwrap(),
            )
        })
        .collect()
}

#[tokio::test]
async fn only_an_admin_with_a_gateway_that_can_sign_in_starts_one() {
    let s = setup("oauth-start").await;
    member(&s.w, s.org.id, "mia", "member").await;
    let start = |who: &'static str, body: Value| as_in(&s.w, who, s.org.id).post(FLOWS, body);
    problem(
        &start("mia", json!({ "url": URL })).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    for bad in [
        json!({}),
        json!({ "url": URL, "catalog_key": "notion" }),
        json!({ "catalog_key": "no-such-entry" }),
        json!({ "url": "http://mcp.example.com/mcp" }),
        json!({ "url": URL, "client": { "client_id": " " } }),
        json!({ "url": URL, "client": { "client_id": "x", "secret_ref": "nothing" } }),
    ] {
        start("olga", bad).await.expect(StatusCode::BAD_REQUEST);
    }
    start("olga", json!({ "catalog_key": "notion" }))
        .await
        .expect(StatusCode::CREATED);

    // A gateway without a public address offers no sign-in.
    let w = world_with(&Arc::new(FakeCheck::default()), &["github"]).await;
    let org = workspace(&w, "oauth-start-none").await;
    let r = as_in(&w, "olga", org.id)
        .post(FLOWS, json!({ "url": URL }))
        .await;
    problem(&r, StatusCode::CONFLICT, "conflict");
}

#[tokio::test]
async fn a_server_is_saved_only_with_the_savers_own_finished_sign_in_to_its_address() {
    let s = setup("oauth-save").await;
    member(&s.w, s.org.id, "ada", "admin").await;
    let save = |who: &'static str, body: Value| as_in(&s.w, who, s.org.id).post(SERVERS, body);

    // Not finished yet.
    let started = as_in(&s.w, "olga", s.org.id)
        .post(FLOWS, json!({ "url": URL }))
        .await
        .expect(StatusCode::CREATED)
        .body;
    save(
        "olga",
        oauth_server("notes", started["id"].as_str().unwrap()),
    )
    .await
    .expect(StatusCode::BAD_REQUEST);

    let (flow, credential) = s.sign_in("olga").await;
    // The console polls it by its public id, and is never handed the token set.
    let flow =
        s.w.public_id("integration_oauth_flows", flow.parse().unwrap())
            .await;
    let seen = as_in(&s.w, "olga", s.org.id)
        .get(&format!("/v1/integrations/oauth-flows/{flow}"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(seen["status"], "done");
    assert_eq!(seen["credential_ref"], Value::Null);
    as_in(&s.w, "ada", s.org.id)
        .get(&format!("/v1/integrations/oauth-flows/{flow}"))
        .await
        .expect(StatusCode::NOT_FOUND);

    save("ada", oauth_server("notes", &flow))
        .await
        .expect(StatusCode::BAD_REQUEST);
    let mut elsewhere = oauth_server("notes", &flow);
    elsewhere["url"] = json!("https://mcp.attacker.example/mcp");
    save("olga", elsewhere)
        .await
        .expect(StatusCode::BAD_REQUEST);
    save(
        "olga",
        json!({ "slug": "notes", "display_name": "Notes", "url": URL, "credential": { "auth": "oauth" } }),
    )
    .await
    .expect(StatusCode::BAD_REQUEST);
    let mut mixed = oauth_server("notes", &flow);
    mixed["credential"]["secret_id"] = json!(s.org.secrets[0]);
    save("olga", mixed).await.expect(StatusCode::BAD_REQUEST);
    // A key or no sign-in takes no flow.
    let mut keyed = custom("keyed", s.org.secrets[0]);
    keyed["credential"]["flow_id"] = json!(flow);
    save("olga", keyed).await.expect(StatusCode::BAD_REQUEST);

    // A server that refuses the sign-in is not saved, and the sign-in may be used again.
    s.check.fails("upstream_unauthorized");
    save("olga", oauth_server("notes", &flow))
        .await
        .expect(StatusCode::UNPROCESSABLE_ENTITY);
    s.check.lists(&["search"]);
    save("olga", oauth_server("notes", &flow))
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(s.material(credential).await, StatusCode::OK);
    // Once.
    save("olga", oauth_server("again", &flow))
        .await
        .expect(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_client_is_kept_only_for_a_sign_in_under_way_and_replaced_when_refused() {
    let s = setup("oauth-client").await;
    let server = s.server().await;
    let started = s
        .start_account("olga", server, json!({ "name": "B" }))
        .await;
    let (flow, _) = s.open(&started).await;
    let client_uri = format!("/internal/v1/oauth-flows/{flow}/mcp-client");
    let put = |client: Value| gateway(&s.w, s.org.id).put(&client_uri, client);
    let with = |field: &str, v: Value| {
        let mut c = registered(None);
        c[field] = v;
        c
    };
    for bad in [
        with("token_endpoint", json!("http://auth.example.com/token")),
        with("issuer", json!("not a url")),
        with("client_id", json!("")),
        with("token_auth", json!("basic")),
        with("source", json!("manual")),
        json!({
            "secret": s.sealed(Uuid::now_v7()), "source": "metadata_document", "token_auth": "basic",
            "issuer": "https://a.example", "authorization_endpoint": "https://a.example/a",
            "token_endpoint": "https://a.example/t", "client_id": "x", "resource": URL,
            "redirect_uri": "https://gw.example/oauth/callback",
        }),
    ] {
        put(bad).await.expect(StatusCode::BAD_REQUEST);
    }

    // The authorization server forgot the client: the next sign-in is told to register another.
    gateway(&s.w, s.org.id)
        .put(
            &format!("/internal/v1/oauth-flows/{flow}"),
            json!({ "reason": "client_refused" }),
        )
        .await
        .expect(StatusCode::NO_CONTENT);
    put(registered(None)).await.expect(StatusCode::NOT_FOUND);
    let started = s
        .start_account("olga", server, json!({ "name": "B" }))
        .await;
    let (flow, told) = s.open(&started).await;
    assert_eq!(told["mcp"]["client"], Value::Null);
    let secret = Uuid::now_v7();
    s.register(flow, registered(Some(s.sealed(secret)))).await;
    assert_eq!(s.material(secret).await, StatusCode::OK);
    s.come_back(&started, flow).await;

    // The server goes, and every client and token set with it.
    as_in(&s.w, "olga", s.org.id)
        .delete(&format!("{SERVERS}/{server}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    for table in [
        "mcp_oauth_clients",
        "mcp_server_accounts",
        "integration_credentials",
    ] {
        assert_eq!(s.w.count(table, s.org.id, "true").await, 0, "{table}");
    }
}

#[tokio::test]
async fn a_client_registered_by_hand_keeps_its_secret_for_the_sign_in_alone() {
    let s = setup("oauth-manual").await;
    let secret = Uuid::now_v7();
    let to_ref = ls_control_plane::public_id::to_ref;
    let mut sealed = s.sealed(secret);
    let fields = sealed.as_object_mut().unwrap();
    fields.remove("key_id");
    fields.remove("credential_id");
    sealed["key_ref"] = json!(to_ref(s.key));
    sealed["credential_ref"] = json!(to_ref(secret));
    let stored = as_in(&s.w, "olga", s.org.id)
        .post("/v1/integrations/credentials", sealed)
        .await;
    let secret_ref = stored.expect(StatusCode::CREATED).body["credential_ref"].clone();
    let start = || {
        as_in(&s.w, "olga", s.org.id).post(
            FLOWS,
            json!({ "url": URL, "client": { "client_id": "client-1", "secret_ref": secret_ref } }),
        )
    };
    let started = start().await.expect(StatusCode::CREATED).body;
    let (flow, told) = s.open(&started).await;
    assert_eq!(told["mcp"]["manual_client_id"], "client-1");
    assert_eq!(told["mcp"]["manual_client_confidential"], true);
    let mut client = registered(None);
    client["source"] = json!("manual");
    client["token_auth"] = json!("post");
    s.register(flow, client).await;
    s.come_back(&started, flow).await;
    as_in(&s.w, "olga", s.org.id)
        .post(
            SERVERS,
            oauth_server("notes", started["id"].as_str().unwrap()),
        )
        .await
        .expect(StatusCode::CREATED);
    // In use by the server now.
    start().await.expect(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_installs_own_app_signs_users_in_and_its_secret_never_reaches_the_api() {
    let s = setup("oauth-install-app").await;
    let start = as_in(&s.w, "olga", s.org.id).post(FLOWS, json!({ "url": URL }));
    let started = start.await.expect(StatusCode::CREATED).body;
    let (flow, _) = s.open(&started).await;
    let mut client = registered(None);
    client["source"] = json!("install_app");
    let uri = format!("/internal/v1/oauth-flows/{flow}/mcp-client");
    // It signs in with a secret, and that secret is the gateway's to keep.
    client["token_auth"] = json!("none");
    let put = |c: Value| gateway(&s.w, s.org.id).put(&uri, c);
    put(client.clone()).await.expect(StatusCode::BAD_REQUEST);
    client["token_auth"] = json!("post");
    let mut with_secret = client.clone();
    with_secret["secret"] = s.sealed(Uuid::now_v7());
    put(with_secret).await.expect(StatusCode::BAD_REQUEST);
    let choose = "https://github.example/apps/locksmith/installations/new";
    client["install_url"] = json!("http://github.example/apps/locksmith");
    put(client.clone()).await.expect(StatusCode::BAD_REQUEST);
    let mut other = registered(None);
    other["install_url"] = json!(choose);
    put(other).await.expect(StatusCode::BAD_REQUEST);
    client["install_url"] = json!(choose);
    s.register(flow, client).await;
    s.come_back(&started, flow).await;
    let id = started["id"].as_str().unwrap();
    let done = as_in(&s.w, "olga", s.org.id)
        .get(&format!("/v1/integrations/oauth-flows/{id}"))
        .await;
    assert_eq!(done.expect(StatusCode::OK).body["install_url"], choose);
    let server = as_in(&s.w, "olga", s.org.id)
        .post(SERVERS, oauth_server("notes", id))
        .await
        .expect(StatusCode::CREATED)
        .body["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mine = as_in(&s.w, "olga", s.org.id)
        .get(&format!("{SERVERS}/{server}/accounts"))
        .await;
    assert_eq!(
        mine.expect(StatusCode::OK).body["items"][0]["install_url"],
        choose
    );
    // Everyone's next sign-in uses it, and the gateway is told whose it is.
    let again = s
        .start_account("olga", server.parse().unwrap(), json!({ "name": "B" }))
        .await;
    let (_, told) = s.open(&again).await;
    assert_eq!(told["mcp"]["client"]["install_app"], true);
    assert_eq!(told["mcp"]["client"]["manual"], false);
    assert_eq!(told["mcp"]["client"]["secret_credential_id"], Value::Null);
}

#[tokio::test]
async fn changing_how_a_server_signs_in_ends_the_accounts_made_for_it() {
    let s = setup("oauth-change").await;
    let server = s.server().await;
    let uri = format!("{SERVERS}/{server}");
    let patch = |body: Value| as_in(&s.w, "olga", s.org.id).patch(&uri, body);
    // Another address needs a sign-in there.
    patch(json!({ "url": "https://mcp.other.example/mcp" }))
        .await
        .expect(StatusCode::BAD_REQUEST);
    patch(json!({ "display_name": "Team notes" }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(s.w.count("mcp_server_accounts", s.org.id, "true").await, 1);
    let changed = patch(json!({ "credential": { "auth": "none" } }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(changed["my_sign_in"], Value::Null);
    assert_eq!(s.w.count("mcp_server_accounts", s.org.id, "true").await, 0);
    as_in(&s.w, "olga", s.org.id)
        .post(&format!("{uri}/accounts/oauth-flows"), json!({}))
        .await
        .expect(StatusCode::CONFLICT);

    // And back, with a new sign-in.
    let (flow, _) = s.sign_in("olga").await;
    let back = patch(json!({ "credential": { "auth": "oauth", "flow_id": flow } }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(back["my_sign_in"], "connected");

    // A server with a key has no accounts.
    let plain = as_in(&s.w, "olga", s.org.id)
        .post(SERVERS, open_server("plain"))
        .await
        .expect(StatusCode::CREATED)
        .body;
    assert_eq!(plain["my_sign_in"], Value::Null);
}

#[tokio::test]
async fn an_admins_own_ended_sign_in_never_marks_the_server_as_failed() {
    let s = setup("oauth-check").await;
    let server = s.server().await;
    let check = || async {
        as_in(&s.w, "olga", s.org.id)
            .post(&format!("{SERVERS}/{server}/connection-check"), json!({}))
            .await
            .expect(StatusCode::OK)
            .body
    };
    let ran = || s.check.ran.lock().unwrap().len();
    for ended in ["sign_in_needed", "sign_in_unavailable"] {
        // The server is asked again without the account, and asks for a sign-in: it works.
        let before = ran();
        s.check.fails_once(ended);
        s.check.fails("upstream_oauth_required");
        assert_eq!(check().await["status"], "active", "{ended}");
        assert_eq!(ran(), before + 2);
        // One that is down is still told apart.
        s.check.fails_once(ended);
        s.check.fails("upstream_unreachable");
        assert_eq!(check().await["status"], "failing", "{ended}");
    }
}

#[tokio::test]
async fn an_ended_default_account_shows_and_signing_in_again_from_settings_renews_it() {
    let s = setup("oauth-again").await;
    let server = s.server().await;
    s.add_account("olga", server, json!({ "name": "Home" }))
        .await;
    let mut c = s.w.pg.admin().await;
    sql::query("UPDATE mcp_server_accounts SET status = 'needs_sign_in' WHERE server_id = $1 AND is_default")
        .bind(server)
        .execute(&mut c)
        .await
        .unwrap();
    let uri = format!("{SERVERS}/{server}");
    let seen = as_in(&s.w, "olga", s.org.id).get(&uri).await;
    assert_eq!(
        seen.expect(StatusCode::OK).body["my_sign_in"],
        "needs_sign_in",
        "another working account does not serve the agents"
    );

    let (flow, credential) = s.sign_in("olga").await;
    let saved = as_in(&s.w, "olga", s.org.id)
        .patch(
            &uri,
            json!({ "credential": { "auth": "oauth", "flow_id": flow } }),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(saved["my_sign_in"], "connected");
    let list = s.accounts("olga", server).await;
    assert_eq!(names(&list), [("Account", true), ("Home", false)]);
    assert_eq!(list["items"][0]["status"], "connected");
    assert_eq!(s.material(credential).await, StatusCode::OK);
}

#[tokio::test]
async fn a_user_signs_in_only_to_a_server_an_admin_gave_them_access_to() {
    let s = setup("oauth-access").await;
    let server = s.server().await;
    let mia = member(&s.w, s.org.id, "mia", "member").await;
    member(&s.w, s.org.id, "sam", "member").await;
    let uri = format!("{SERVERS}/{server}/accounts/oauth-flows");
    let start = |who: &'static str| {
        let call = as_in(&s.w, who, s.org.id);
        let uri = uri.clone();
        async move { call.post(&uri, json!({})).await }
    };
    let standing = |who: &'static str| {
        let call = as_in(&s.w, who, s.org.id);
        async move {
            let list = call.get(SERVERS).await.expect(StatusCode::OK).body;
            list["items"][0]["my_sign_in"].as_str().unwrap().to_owned()
        }
    };

    // A new server gives nobody anything; whoever manages it may still sign in.
    assert_eq!(standing("mia").await, "no_access");
    problem(&start("mia").await, StatusCode::FORBIDDEN, "policy-denied");
    start("olga").await.expect(StatusCode::CREATED);

    // An allow opens it to the user it names alone, unless a guardrail denies them everything.
    let of_mia = |effect: &str| json!({ "subject_kind": "user", "subject_id": mia, "tools": "all", "effect": effect });
    let drop_rule = |id: Uuid| {
        let call = as_in(&s.w, "olga", s.org.id);
        let uri = format!("{}/{id}", rules_uri(server));
        async move { call.delete(&uri).await.expect(StatusCode::NO_CONTENT) }
    };
    let deny = rule(&s.w, s.org.id, server, of_mia("deny")).await;
    let allow = rule(&s.w, s.org.id, server, of_mia("allow")).await;
    assert_eq!(standing("mia").await, "no_access");
    drop_rule(deny).await;
    assert_eq!(standing("mia").await, "not_connected");
    assert_eq!(standing("sam").await, "no_access");
    problem(&start("sam").await, StatusCode::FORBIDDEN, "policy-denied");
    s.add_account("mia", server, json!({})).await;
    assert_eq!(standing("mia").await, "connected");

    // Access taken away: the account stays hers to remove, and no sign-in starts.
    drop_rule(allow).await;
    assert_eq!(standing("mia").await, "no_access");
    problem(&start("mia").await, StatusCode::FORBIDDEN, "policy-denied");
    assert_eq!(names(&s.accounts("mia", server).await).len(), 1);

    // Access that one agent of hers asked for: she signs in for it, and nobody else does.
    let hers = agent(&s.w, s.org.id, "hers", Some(mia)).await;
    s.w.exec(
        "INSERT INTO mcp_access_rules (org_id, server_id, subject_kind, agent_id, tools, risk_max, effect, \
           expires_at, request_id) \
         SELECT org_id, id, 'agent', $2, 'risk', 'read', 'allow', now() + interval '1 hour', uuidv7() \
           FROM mcp_servers WHERE id = $1",
        &[server, hers],
    )
    .await;
    assert_eq!(standing("mia").await, "connected");
    assert_eq!(standing("sam").await, "no_access");
    s.w.exec(
        "DELETE FROM mcp_access_rules WHERE server_id = $1",
        &[server],
    )
    .await;
    assert_eq!(standing("mia").await, "no_access");

    // A steward of the server manages it, so needs no rule.
    let group = group_of(&s.w, s.org.id, "design", &[mia]).await;
    sql::query("UPDATE mcp_servers SET steward_group_id = $2 WHERE id = $1")
        .bind(server)
        .bind(group)
        .execute(&mut s.w.pg.admin().await)
        .await
        .unwrap();
    assert_eq!(standing("mia").await, "connected");
}
