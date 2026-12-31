//! The agent sign-in for MCP clients (c1-connect-agent): metadata, registration, the Connect
//! page's approval and the token endpoint.

mod common;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::people::{Reply, World};
use ls_control_plane::agent_token::{AgentTokenSigner, JwkSet, verify};
use ls_control_plane::app::{AgentOAuth, AppState};
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::db::sql::{self, PgConnection};
use ls_control_plane::project_access::{
    AccessFuture, Caller, OpenAccess, ProjectAccessSource, ProjectRole, ProjectScope,
};
use secrecy::SecretString;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

const CONSOLE: &str = "https://console.example.test";
const ISS: &str = "https://console.example.test/v1/oauth";
const REDIRECT: &str = "http://localhost:53682/callback";
const TOKEN: &str = "/v1/oauth/token";
const AUTHORIZE: &str = "/v1/oauth/authorize";

fn configure(s: AppState) -> AppState {
    let signer = AgentTokenSigner::from_seed(Zeroizing::new([0x5a; 32])).unwrap();
    s.with_agent_signer(signer)
        .with_agent_oauth(AgentOAuth::new(CONSOLE, None))
}

async fn world() -> World {
    World::start_with(configure).await
}

struct Org {
    id: Uuid,
    /// Project a: two secrets. Project b: one, and one disabled.
    a: Uuid,
    b: Uuid,
    a_dev: Uuid,
    a_prod: Uuid,
    b_key: Uuid,
}

async fn org(w: &World, name: &str) -> Org {
    let r = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": name }))
        .await;
    let id: Uuid = w
        .internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
        .await;
    let mut c = w.pg.admin().await;
    let mut projects = Vec::new();
    for name in ["a", "b"] {
        let project: Uuid =
            sql::query_scalar("INSERT INTO projects (org_id, name) VALUES ($1, $2) RETURNING id")
                .bind(id)
                .bind(name)
                .fetch_one(&mut c)
                .await
                .unwrap();
        let env: Uuid = sql::query_scalar(
            "INSERT INTO environments (org_id, project_id, name) VALUES ($1, $2, 'e') RETURNING id",
        )
        .bind(id)
        .bind(project)
        .fetch_one(&mut c)
        .await
        .unwrap();
        projects.push((project, env));
    }
    let mut secret = async |(project, env): (Uuid, Uuid), name: &str, disabled: bool| -> Uuid {
        sql::query_scalar(
            // Only a honey secret can be disabled.
            "INSERT INTO secrets \
             (org_id, project_id, environment_id, name, kind, honey_template, disabled_at) \
             VALUES ($1, $2, $3, $4, CASE WHEN $5 THEN 'honey' ELSE 'standard' END, \
                     CASE WHEN $5 THEN 'github_pat' END, CASE WHEN $5 THEN now() END) \
             RETURNING id",
        )
        .bind(id)
        .bind(project)
        .bind(env)
        .bind(name)
        .bind(disabled)
        .fetch_one(&mut c)
        .await
        .unwrap()
    };
    let a_dev = secret(projects[0], "DEV_KEY", false).await;
    let a_prod = secret(projects[0], "PROD_KEY", false).await;
    let b_key = secret(projects[1], "B_KEY", false).await;
    secret(projects[1], "OFF_KEY", true).await;
    Org {
        id,
        a: projects[0].0,
        b: projects[1].0,
        a_dev,
        a_prod,
        b_key,
    }
}

/// A PKCE verifier and its S256 challenge.
fn pkce() -> (String, String) {
    let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

async fn register(w: &World, name: &str) -> String {
    let body = json!({ "client_name": name, "redirect_uris": ["http://localhost/callback"] });
    let r = w.anonymous().post("/v1/oauth/register", body).await;
    let r = r.expect(StatusCode::CREATED);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_eq!(r.body["client_name"], name);
    assert_eq!(r.body["token_endpoint_auth_method"], "none");
    r.body["client_id"].as_str().unwrap().to_owned()
}

struct Approved {
    body: Value,
    back: url::Url,
    code: String,
    verifier: String,
    agent: Uuid,
}

async fn authorize(w: &World, org: Uuid, client_id: &str, extra: Value) -> Approved {
    let (verifier, challenge) = pkce();
    let mut body = json!({
        "client_id": client_id,
        "redirect_uri": REDIRECT,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "st-1",
    });
    for (name, value) in extra.as_object().unwrap() {
        body[name] = value.clone();
    }
    let call = w
        .anonymous()
        .dev(org)
        .header("user-agent", "Mozilla/5.0 (test)")
        .header("x-forwarded-for", "203.0.113.7");
    let r = call.post(AUTHORIZE, body).await.expect(StatusCode::OK);
    assert_eq!(r.headers["cache-control"], "no-store");
    let back = url::Url::parse(r.body["redirect_to"].as_str().unwrap()).unwrap();
    let code = back
        .query_pairs()
        .find(|(name, _)| name == "code")
        .unwrap()
        .1
        .into_owned();
    let agent = r.body["agent"]["id"].as_str().unwrap().parse().unwrap();
    Approved {
        body: r.body,
        back,
        code,
        verifier,
        agent,
    }
}

fn form(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

async fn token(w: &World, pairs: &[(&str, &str)]) -> Reply {
    w.anonymous().post_form(TOKEN, form(pairs)).await
}

fn param(back: &url::Url, name: &str) -> Option<String> {
    back.query_pairs()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.into_owned())
}

async fn granted(w: &World, agent: Uuid) -> Vec<Uuid> {
    let mut c = w.pg.admin().await;
    sql::query_scalar("SELECT secret_id FROM agent_grants WHERE agent_id = $1 ORDER BY secret_id")
        .bind(agent)
        .fetch_all(&mut c)
        .await
        .unwrap()
}

fn sorted(mut ids: Vec<Uuid>) -> Vec<Uuid> {
    ids.sort();
    ids
}

#[tokio::test]
async fn metadata_is_served_where_mcp_clients_look_for_it() {
    let w = world().await;
    for path in [
        "/v1/oauth/.well-known/oauth-authorization-server",
        "/v1/oauth/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server/v1/oauth",
        "/.well-known/openid-configuration/v1/oauth",
    ] {
        let r = w.anonymous().get(path).await.expect(StatusCode::OK);
        assert_eq!(r.headers["cache-control"], "public, max-age=300");
        assert_eq!(r.body["issuer"], ISS);
        assert_eq!(
            r.body["authorization_endpoint"],
            format!("{CONSOLE}/connect")
        );
        assert_eq!(r.body["token_endpoint"], format!("{ISS}/token"));
        assert_eq!(r.body["registration_endpoint"], format!("{ISS}/register"));
        assert_eq!(r.body["jwks_uri"], format!("{ISS}/jwks.json"));
        assert_eq!(r.body["code_challenge_methods_supported"], json!(["S256"]));
        assert_eq!(
            r.body["token_endpoint_auth_methods_supported"],
            json!(["none", "client_secret_basic", "client_secret_post"])
        );
        assert!(
            r.body["grant_types_supported"]
                .as_array()
                .unwrap()
                .contains(&json!("client_credentials"))
        );
        assert_eq!(
            r.body["authorization_response_iss_parameter_supported"],
            true
        );
    }
    let keys = w.anonymous().get("/v1/oauth/jwks.json").await;
    let keys = keys.expect(StatusCode::OK);
    assert_eq!(keys.headers["cache-control"], "public, max-age=60");
    assert_eq!(keys.body["keys"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn another_front_door_is_the_issuer_when_one_is_named() {
    let w = World::start_with(|s| {
        s.with_agent_oauth(AgentOAuth::new(
            "https://console.example.test/",
            Some("https://gw.example/v1/oauth/"),
        ))
    })
    .await;
    let r = w
        .anonymous()
        .get("/v1/oauth/.well-known/oauth-authorization-server")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["issuer"], "https://gw.example/v1/oauth");
    assert_eq!(
        r.body["authorization_endpoint"],
        format!("{CONSOLE}/connect")
    );
    assert_eq!(
        r.body["token_endpoint"],
        "https://gw.example/v1/oauth/token"
    );
}

#[tokio::test]
async fn without_a_console_url_the_sign_in_is_not_served() {
    let w = World::start().await;
    let get = w
        .anonymous()
        .get("/v1/oauth/.well-known/oauth-authorization-server")
        .await;
    get.expect(StatusCode::NOT_FOUND);
    let body = json!({ "redirect_uris": ["http://localhost/callback"] });
    let post = w.anonymous().post("/v1/oauth/register", body).await;
    post.expect(StatusCode::NOT_FOUND);
    let t = token(&w, &[("grant_type", "refresh_token")]).await;
    t.expect(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn registration_refuses_unsafe_redirects_with_an_oauth_error() {
    let w = world().await;
    let body = json!({ "redirect_uris": ["http://evil.example/cb"] });
    let r = w.anonymous().post("/v1/oauth/register", body).await;
    let r = r.expect(StatusCode::BAD_REQUEST);
    assert_eq!(r.body["error"], "invalid_redirect_uri");
    let body = json!({
        "redirect_uris": ["https://x.example/cb"],
        "token_endpoint_auth_method": "client_secret_basic",
    });
    let r = w.anonymous().post("/v1/oauth/register", body).await;
    assert_eq!(
        r.expect(StatusCode::BAD_REQUEST).body["error"],
        "invalid_client_metadata"
    );
}

#[tokio::test]
async fn connecting_a_client_makes_one_agent_grants_the_persons_secrets_and_gives_tokens() {
    let w = world().await;
    let o = org(&w, "connect-1").await;
    let client_id = register(&w, "Claude Code").await;
    let a = authorize(
        &w,
        o.id,
        &client_id,
        json!({ "timezone": "Asia/Jerusalem" }),
    )
    .await;
    assert_eq!(a.back.as_str().split('?').next().unwrap(), REDIRECT);
    assert_eq!(param(&a.back, "state").as_deref(), Some("st-1"));
    assert_eq!(param(&a.back, "iss").as_deref(), Some(ISS));
    assert_eq!(a.body["agent"]["name"], "Claude Code");
    // The open build: every member is admin of every project. A disabled secret is left out.
    assert_eq!(a.body["granted"], 3);
    assert_eq!(
        granted(&w, a.agent).await,
        sorted(vec![o.a_dev, o.a_prod, o.b_key])
    );

    // Its profile: the client as it registered, the browser that approved it (the dev service
    // sees addresses).
    let profiles = w.anonymous().dev(o.id).get("/v1/agent-profiles").await;
    let profiles = profiles.expect(StatusCode::OK).body;
    assert_eq!(profiles["network"], true);
    let mine = profiles["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["agent_id"] == a.agent.to_string())
        .unwrap();
    assert_eq!(mine["agent_name"], "Claude Code");
    assert_eq!(mine["credential"], "oauth");
    assert_eq!(mine["product"], "Claude Code");
    assert_eq!(mine["registration"]["name"], "Claude Code");
    assert_eq!(mine["registration"]["returns_to"], "this computer");
    assert_eq!(mine["connected"]["timezone"], "Asia/Jerusalem");
    assert_eq!(mine["connected"]["user_agent"], "Mozilla/5.0 (test)");
    assert_eq!(mine["connected"]["ip"], "203.0.113.7");

    // Agent data model v2: the agent says itself that it is the approving user's agent.
    let mut c = w.pg.admin().await;
    let (kind, owner, approver): (String, Option<Uuid>, Option<Uuid>) = sql::query_as(
        "SELECT a.kind, a.owner_user_id, \
           (SELECT o.created_by FROM agent_oauth_codes o WHERE o.agent_id = a.id LIMIT 1) \
         FROM agents a WHERE a.id = $1",
    )
    .bind(a.agent)
    .fetch_one(&mut c)
    .await
    .unwrap();
    drop(c);
    // A console sign-in makes it the approving user's agent; the dev org header has no user, so there it is a
    // agent identity.
    assert_eq!(
        kind,
        if approver.is_some() {
            "user"
        } else {
            "agent_identity"
        }
    );
    assert_eq!(owner, approver);

    let exchange = [
        ("grant_type", "authorization_code"),
        ("code", a.code.as_str()),
        ("code_verifier", a.verifier.as_str()),
        ("redirect_uri", REDIRECT),
        ("client_id", client_id.as_str()),
    ];
    let tok = token(&w, &exchange).await.expect(StatusCode::OK);
    assert_eq!(tok.headers["cache-control"], "no-store");
    assert_eq!(tok.body["token_type"], "Bearer");
    assert_eq!(tok.body["expires_in"], 900);
    let access = tok.body["access_token"].as_str().unwrap();
    assert_eq!(access.split('.').count(), 3);
    let refresh = tok.body["refresh_token"].as_str().unwrap().to_owned();
    assert!(refresh.starts_with("lse_"));
    let mut fields: Vec<_> = tok.body.as_object().unwrap().keys().cloned().collect();
    fields.sort();
    assert_eq!(
        fields,
        ["access_token", "expires_in", "refresh_token", "token_type"]
    );

    // On the ledger: the agent, its grants, and the replaced secret by the agent itself.
    let ledger = w.ledger(o.id).await;
    let kinds: Vec<_> = ledger.iter().map(|e| e.0.as_str()).collect();
    assert_eq!(kinds.iter().filter(|k| **k == "agent.created").count(), 1);
    assert_eq!(kinds.iter().filter(|k| **k == "grant.created").count(), 3);
    let rotated = ledger.iter().find(|e| e.0 == "agent.rotated").unwrap();
    assert_eq!(rotated.1, format!("agent:{}", a.agent));
    let text = format!("{ledger:?}");
    assert!(!text.contains(&a.code) && !text.contains(&refresh) && !text.contains(access));

    // The code is stored only as its hash, and is good once.
    let mut c = w.pg.admin().await;
    let stored: String =
        sql::query_scalar("SELECT code_hash FROM agent_oauth_codes WHERE agent_id = $1")
            .bind(a.agent)
            .fetch_one(&mut c)
            .await
            .unwrap();
    let hash: String = Sha256::digest(a.code.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(stored, hash);
    let again = token(&w, &exchange[..4])
        .await
        .expect(StatusCode::BAD_REQUEST);
    assert_eq!(
        again.body,
        json!({ "error": "invalid_grant", "error_description": "the code is not valid" })
    );

    // Refresh: a new access token, the same refresh token. JSON works too (the gateway's proxy).
    let r = token(
        &w,
        &[("grant_type", "refresh_token"), ("refresh_token", &refresh)],
    )
    .await;
    let r = r.expect(StatusCode::OK);
    assert_eq!(r.body["refresh_token"], refresh.as_str());
    assert_eq!(r.body["expires_in"], 900);
    let as_json = json!({ "grant_type": "refresh_token", "refresh_token": refresh });
    let j = w
        .anonymous()
        .post(TOKEN, as_json)
        .await
        .expect(StatusCode::OK);
    assert_eq!(j.body["refresh_token"], refresh.as_str());

    // The access token is an agent token for this agent and org, verifiable with the issuer's keys.
    let keys = w.anonymous().get("/v1/oauth/jwks.json").await.body;
    let set: JwkSet = serde_json::from_value(keys).unwrap();
    let claims = verify(access, &set.keys[0].verifying_key().unwrap()).unwrap();
    assert_eq!(claims.sub, a.agent);
    assert_eq!(claims.org, o.id);
    assert_eq!(claims.exp - claims.iat, 15 * 60);

    // Deleting the agent ends the connection.
    let gone = w.anonymous().dev(o.id);
    gone.delete(&format!("/v1/agents/{}", a.agent))
        .await
        .expect(StatusCode::NO_CONTENT);
    let r = token(
        &w,
        &[("grant_type", "refresh_token"), ("refresh_token", &refresh)],
    )
    .await;
    assert_eq!(
        r.expect(StatusCode::BAD_REQUEST).body["error"],
        "invalid_grant"
    );
}

#[tokio::test]
async fn a_wrong_verifier_redirect_or_client_and_an_unknown_grant_type_are_refused() {
    let w = world().await;
    let o = org(&w, "connect-2").await;
    let client_id = register(&w, "Claude Code").await;
    let other = register(&w, "Other").await;
    let a = authorize(&w, o.id, &client_id, json!({})).await;
    let (stranger, _) = pkce();
    let base = [
        ("grant_type", "authorization_code"),
        ("code", a.code.as_str()),
        ("code_verifier", a.verifier.as_str()),
        ("redirect_uri", REDIRECT),
    ];
    let with = |name: &'static str, value: &'static str| {
        let mut pairs: Vec<(&str, &str)> =
            base.iter().copied().filter(|(n, _)| *n != name).collect();
        pairs.push((name, value));
        pairs
    };
    let stranger: &'static str = Box::leak(stranger.into_boxed_str());
    let other: &'static str = Box::leak(other.into_boxed_str());
    let refused = [
        (with("code_verifier", stranger), "invalid_grant"),
        (
            with("redirect_uri", "http://localhost:1/callback"),
            "invalid_grant",
        ),
        (with("client_id", other), "invalid_grant"),
        (with("code", "lsac_garbage"), "invalid_grant"),
        (vec![("grant_type", "password")], "unsupported_grant_type"),
        (vec![], "unsupported_grant_type"),
        (
            vec![
                ("grant_type", "refresh_token"),
                ("refresh_token", "lse_nope"),
            ],
            "invalid_grant",
        ),
        (vec![("grant_type", "refresh_token")], "invalid_grant"),
    ];
    for (pairs, error) in refused {
        let r = token(&w, &pairs).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{pairs:?}: {}", r.body);
        assert_eq!(r.body["error"], error, "{pairs:?}");
        assert_eq!(r.headers["cache-control"], "no-store");
        assert!(!r.body.to_string().contains(&a.code));
    }
    // A code for an org that does not exist.
    let (verifier, _) = pkce();
    let mut raw = Uuid::new_v4().as_bytes().to_vec();
    raw.extend_from_slice(&[7u8; 32]);
    let ghost = format!("lsac_{}", URL_SAFE_NO_PAD.encode(raw));
    let r = token(&w, &with("code", Box::leak(ghost.into_boxed_str()))).await;
    assert_eq!(
        r.expect(StatusCode::BAD_REQUEST).body["error"],
        "invalid_grant"
    );
    let _ = verifier;

    // The refused attempts did not spend the code: its holder still exchanges it.
    token(&w, &base).await.expect(StatusCode::OK);
}

#[tokio::test]
async fn an_expired_code_is_refused() {
    let w = world().await;
    let o = org(&w, "connect-expired").await;
    let client_id = register(&w, "Claude Code").await;
    let a = authorize(&w, o.id, &client_id, json!({})).await;
    w.exec(
        "UPDATE agent_oauth_codes SET expires_at = now() - interval '1 second' WHERE agent_id = $1",
        &[a.agent],
    )
    .await;
    let r = token(
        &w,
        &[
            ("grant_type", "authorization_code"),
            ("code", &a.code),
            ("code_verifier", &a.verifier),
            ("redirect_uri", REDIRECT),
        ],
    )
    .await;
    assert_eq!(
        r.expect(StatusCode::BAD_REQUEST).body["error"],
        "invalid_grant"
    );
}

#[tokio::test]
async fn an_unregistered_redirect_or_a_missing_s256_challenge_is_refused() {
    let w = world().await;
    let o = org(&w, "connect-3").await;
    let client_id = register(&w, "Claude Code").await;
    let (_, challenge) = pkce();
    let good =
        json!({ "client_id": client_id, "redirect_uri": REDIRECT, "code_challenge": challenge });
    let with = |name: &str, value: Value| {
        let mut body = good.clone();
        body[name] = value;
        body
    };
    for body in [
        with("redirect_uri", json!("https://evil.example/cb")),
        with("client_id", json!("nope")),
        with("code_challenge_method", json!("plain")),
        with("code_challenge", json!("short")),
        with("state", json!("x".repeat(1025))),
        with("secret_ids", json!(["not-a-uuid"])),
        with("unknown", json!(1)),
    ] {
        let shown = body.to_string();
        let r = w.anonymous().dev(o.id).post(AUTHORIZE, body).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{shown}: {}", r.body);
    }
    let nobody = w.anonymous().post(AUTHORIZE, good).await;
    nobody.expect(StatusCode::UNAUTHORIZED);
    assert_eq!(w.count("agent_oauth_codes", o.id, "true").await, 0);
    assert_eq!(w.count("agents", o.id, "true").await, 0);
}

/// A stand-in for a paid source: the caller holds the roles in `projects` and nothing else.
#[derive(Default)]
struct Reach {
    projects: Mutex<Option<Vec<(Uuid, ProjectRole)>>>,
}

impl ProjectAccessSource for Reach {
    fn scope<'a>(
        &'a self,
        c: &'a mut PgConnection,
        caller: Caller,
    ) -> AccessFuture<'a, ProjectScope> {
        let projects = self.projects.lock().unwrap().clone();
        match projects {
            None => OpenAccess.scope(c, caller),
            Some(projects) => Box::pin(async move {
                Ok(ProjectScope {
                    everywhere: None,
                    projects: projects.into_iter().collect(),
                    only: None,
                })
            }),
        }
    }
}

#[tokio::test]
async fn only_what_the_person_may_use_is_granted_developer_or_admin_never_viewer() {
    let reach = Arc::new(Reach::default());
    let source: Arc<dyn ProjectAccessSource> = reach.clone();
    let w = World::start_with(|s| configure(s).with_project_access(source)).await;
    let o = org(&w, "connect-4").await;
    *reach.projects.lock().unwrap() = Some(vec![
        (o.a, ProjectRole::Developer),
        (o.b, ProjectRole::Viewer),
    ]);
    let client_id = register(&w, "Claude Code").await;
    let a = authorize(&w, o.id, &client_id, json!({})).await;
    assert_eq!(a.body["granted"], 2);
    assert_eq!(granted(&w, a.agent).await, sorted(vec![o.a_dev, o.a_prod]));

    // Narrowing to chosen secrets works inside that reach, and a secret outside it is refused.
    let narrow = authorize(&w, o.id, &client_id, json!({ "secret_ids": [o.a_dev] })).await;
    assert_eq!(narrow.body["granted"], 1);
    assert_eq!(narrow.body["agent"]["name"], "Claude Code 2");
    assert_eq!(granted(&w, narrow.agent).await, [o.a_dev]);
    // The console and the API show public ids, so those are taken too.
    let public = w.public_id("secrets", o.a_dev).await;
    let named = authorize(&w, o.id, &client_id, json!({ "secret_ids": [public] })).await;
    assert_eq!(granted(&w, named.agent).await, [o.a_dev]);
    let (_, challenge) = pkce();
    let outside = json!({
        "client_id": client_id,
        "redirect_uri": REDIRECT,
        "code_challenge": challenge,
        "secret_ids": [o.b_key],
    });
    let r = w.anonymous().dev(o.id).post(AUTHORIZE, outside).await;
    r.expect(StatusCode::NOT_FOUND);
    assert_eq!(w.count("agents", o.id, "true").await, 3);

    // A viewer everywhere gets an agent with nothing granted.
    *reach.projects.lock().unwrap() = Some(vec![(o.a, ProjectRole::Viewer)]);
    let none = authorize(&w, o.id, &client_id, json!({})).await;
    assert_eq!(none.body["granted"], 0);
    assert_eq!(none.body["agent"]["name"], "Claude Code 4");
}

/// The sign-in lasts the workspace's sign-in length, counted from the moment the agent signs in; after that the
/// refresh token is refused with words that say what to do.
#[tokio::test]
async fn a_sign_in_ends_after_the_workspaces_sign_in_length() {
    let w = world().await;
    let o = org(&w, "length-1").await;
    let client_id = register(&w, "Claude Code").await;
    let a = authorize(&w, o.id, &client_id, json!({})).await;
    let tok = token(
        &w,
        &[
            ("grant_type", "authorization_code"),
            ("code", a.code.as_str()),
            ("code_verifier", a.verifier.as_str()),
            ("redirect_uri", REDIRECT),
            ("client_id", client_id.as_str()),
        ],
    )
    .await
    .expect(StatusCode::OK);
    let refresh = tok.body["refresh_token"].as_str().unwrap().to_owned();

    // 90 days by default, from now.
    let mut c = w.pg.admin().await;
    let days: f64 = sql::query_scalar(
        "SELECT extract(epoch FROM expires_at - now())::float8 / 86400 FROM agent_credentials \
         WHERE agent_id = $1 AND revoked_at IS NULL",
    )
    .bind(a.agent)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert!((89.9..=90.0).contains(&days), "{days}");
    // Agent data model v2: the sign-in is the agent's live `oauth` credential, with an end.
    let (kind, same_end): (String, bool) = sql::query_as(
        "SELECT cr.kind, cr.expires_at IS NOT NULL FROM agent_credentials cr \
         WHERE cr.agent_id = $1 AND cr.revoked_at IS NULL",
    )
    .bind(a.agent)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!((kind.as_str(), same_end), ("oauth", true));
    drop(c);
    token(
        &w,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
        ],
    )
    .await
    .expect(StatusCode::OK);
    // Idle past the workspace's limit (30 days by default): signed out, as at the end.
    let mut c = w.pg.admin().await;
    sql::query(
        "UPDATE agent_credentials SET last_used_at = now() - interval '31 days' \
         WHERE agent_id = $1 AND revoked_at IS NULL",
    )
    .bind(a.agent)
    .execute(&mut c)
    .await
    .unwrap();
    let idle = token(
        &w,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
        ],
    )
    .await
    .expect(StatusCode::BAD_REQUEST);
    assert_eq!(idle.body["error"], "invalid_grant", "{:?}", idle.body);
    sql::query(
        "UPDATE agent_credentials SET last_used_at = now() WHERE agent_id = $1 AND revoked_at IS NULL",
    )
    .bind(a.agent)
    .execute(&mut c)
    .await
    .unwrap();
    let again = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh.as_str()),
    ];
    token(&w, &again).await.expect(StatusCode::OK);

    // Past its end: refused, and the agent must sign in again.
    sql::query(
        "UPDATE agent_credentials SET expires_at = now() - interval '1 second' \
         WHERE agent_id = $1 AND revoked_at IS NULL",
    )
    .bind(a.agent)
    .execute(&mut c)
    .await
    .unwrap();
    let r = token(&w, &again).await.expect(StatusCode::BAD_REQUEST);
    assert_eq!(
        r.body,
        json!({ "error": "invalid_grant",
                "error_description": "the agent's sign-in reached the workspace's sign-in length; sign the agent in again" })
    );
    // A wrong token past the end still only hears that it is wrong.
    let r = token(
        &w,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", "lse_nope"),
        ],
    )
    .await
    .expect(StatusCode::BAD_REQUEST);
    assert_ne!(
        r.body["error_description"],
        "the agent's sign-in reached the workspace's sign-in length; sign the agent in again"
    );
}

/// `Authorization: Basic` for a client id and secret (neither has a character that needs encoding).
fn basic(id: &str, secret: &str) -> String {
    let pair = format!("{id}:{secret}");
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(pair)
    )
}

const CLIENT_CREDENTIALS: &str = "grant_type=client_credentials";

/// An agent made through the API: its public id, uuid and enrollment secret.
async fn enrolled(w: &World, org: Uuid, name: &str) -> (String, Uuid, String) {
    let made = w
        .anonymous()
        .dev(org)
        .post("/v1/agents", json!({ "name": name }))
        .await
        .expect(StatusCode::CREATED);
    let id: Uuid = made.body["agent"]["id"].as_str().unwrap().parse().unwrap();
    (
        w.public_id("agents", id).await,
        id,
        made.body["enrollment_secret"].as_str().unwrap().to_owned(),
    )
}

#[tokio::test]
async fn client_credentials_that_do_not_prove_the_agent_are_one_invalid_client() {
    let w = world().await;
    let o = org(&w, "machine-1").await;
    let (bot, _, secret) = enrolled(&w, o.id, "bot").await;
    let (other, _, _) = enrolled(&w, o.id, "other").await;
    // A user's sign-in: its refresh token has the shape of an enrollment secret, and is not one.
    let client = register(&w, "Claude Code").await;
    let a = authorize(&w, o.id, &client, json!({})).await;
    let exchange = [
        ("grant_type", "authorization_code"),
        ("code", a.code.as_str()),
        ("code_verifier", a.verifier.as_str()),
        ("redirect_uri", REDIRECT),
    ];
    let signed_in = token(&w, &exchange).await.expect(StatusCode::OK);
    let refresh = signed_in.body["refresh_token"].as_str().unwrap().to_owned();
    let person = w.public_id("agents", a.agent).await;

    let mut wrong = secret.clone();
    let last = if wrong.pop() == Some('A') { 'B' } else { 'A' };
    wrong.insert(wrong.len() - 4, last);
    let long = "x".repeat(300);
    let headers = [
        basic(&other, &secret),
        basic(&client, &secret),
        basic("", &secret),
        basic(&bot, &wrong),
        basic(&bot, "lse_nope"),
        basic(&bot, &long),
        basic(&person, &refresh),
        "Basic ???".to_owned(),
        "Bearer x".to_owned(),
    ];
    let mut replies = Vec::new();
    for h in &headers {
        let call = w.anonymous().header("authorization", h);
        replies.push(call.post_form(TOKEN, CLIENT_CREDENTIALS.into()).await);
    }
    let grant = ("grant_type", "client_credentials");
    replies.push(token(&w, &[grant]).await);
    replies.push(token(&w, &[grant, ("client_id", &bot)]).await);
    replies.push(token(&w, &[grant, ("client_secret", &secret)]).await);
    for (i, r) in replies.into_iter().enumerate() {
        let r = r.expect(StatusCode::UNAUTHORIZED);
        assert_eq!(r.body["error"], "invalid_client", "{i}");
        assert_eq!(r.headers["www-authenticate"], "Basic realm=\"locksmith\"");
        assert_eq!(r.headers["cache-control"], "no-store");
        assert!(!r.body.to_string().contains(&secret), "{i}");
    }

    // Two ways to authenticate at once are refused (RFC 6749 section 2.3).
    let twice = form(&[grant, ("client_secret", &secret)]);
    let r = w.anonymous().header("authorization", &basic(&bot, &secret));
    let r = r.post_form(TOKEN, twice).await;
    let r = r.expect(StatusCode::BAD_REQUEST);
    assert_eq!(r.body["error"], "invalid_request");
}

#[tokio::test]
async fn an_agent_signs_in_with_its_id_and_enrollment_secret_until_it_is_deleted() {
    let w = world().await;
    let o = org(&w, "machine-2").await;
    let (bot, id, secret) = enrolled(&w, o.id, "bot").await;
    let pairs = [
        ("grant_type", "client_credentials"),
        ("client_id", bot.as_str()),
        ("client_secret", secret.as_str()),
    ];
    let as_json = json!({
        "grant_type": "client_credentials", "client_id": bot, "client_secret": secret,
    });
    let replies = [
        w.anonymous()
            .header("authorization", &basic(&bot, &secret))
            .post_form(TOKEN, CLIENT_CREDENTIALS.into())
            .await,
        token(&w, &pairs).await,
        // What the gateway's proxy sends.
        w.anonymous().post(TOKEN, as_json).await,
    ];
    let keys = w.anonymous().get("/v1/oauth/jwks.json").await.body;
    let set: JwkSet = serde_json::from_value(keys).unwrap();
    for r in replies {
        let r = r.expect(StatusCode::OK);
        assert_eq!(r.headers["cache-control"], "no-store");
        assert_eq!(r.body["token_type"], "Bearer");
        assert_eq!(r.body["expires_in"], 900);
        // The client asks again: there is no refresh token (RFC 6749 section 4.4.3).
        assert_eq!(r.body.as_object().unwrap().len(), 3);
        let access = r.body["access_token"].as_str().unwrap();
        let claims = verify(access, &set.keys[0].verifying_key().unwrap()).unwrap();
        assert_eq!((claims.sub, claims.org), (id, o.id));
    }

    let gone = w.anonymous().dev(o.id);
    gone.delete(&format!("/v1/agents/{id}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    let r = token(&w, &pairs).await.expect(StatusCode::UNAUTHORIZED);
    assert_eq!(r.body["error"], "invalid_client");
}

/// The gateway forwards a client's sign-in with its own service token in `Authorization`, and names the client's
/// address, which nobody else may do.
#[tokio::test]
async fn a_sign_in_the_gateway_forwards_is_checked_against_the_agents_own_address() {
    const SERVICE: &str = "0123456789abcdef0123456789abcdef";
    let w = World::start_with(|s| {
        configure(s).with_service_token(ServiceToken::new(SecretString::from(SERVICE)))
    })
    .await;
    let o = org(&w, "machine-3").await;
    let (office, _, secret) = enrolled(&w, o.id, "office").await;
    let body = json!({
        "grant_type": "client_credentials", "client_id": office, "client_secret": secret,
    });
    let gateway = format!("Bearer {SERVICE}");
    let send = async |auth: &str, named: Option<&str>, own: &str| {
        let mut call = w
            .anonymous()
            .header("authorization", auth)
            .header("x-forwarded-for", own);
        if let Some(ip) = named {
            call = call.header("x-locksmith-client-ip", ip);
        }
        call.post(TOKEN, body.clone()).await.status
    };
    // No allow-list: the gateway's own token beside the body is not a second client credential.
    assert_eq!(send(&gateway, None, "10.0.0.5").await, StatusCode::OK);

    let mut c = w.pg.admin().await;
    sql::query(
        "UPDATE agent_credentials SET allowed_cidrs = '{203.0.113.0/24,10.0.0.0/8}' WHERE org_id = $1",
    )
    .bind(o.id)
    .execute(&mut c)
    .await
    .unwrap();
    let (inside, outside) = (Some("203.0.113.9"), Some("198.51.100.7"));
    let refused = StatusCode::UNAUTHORIZED;
    // The gateway's own address is in the list; the agent's is what counts.
    assert_eq!(send(&gateway, outside, "10.0.0.5").await, refused);
    assert_eq!(send(&gateway, None, "10.0.0.5").await, refused);
    assert_eq!(send(&gateway, Some("nope"), "10.0.0.5").await, refused);
    assert_eq!(send(&gateway, inside, "10.0.0.5").await, StatusCode::OK);
    // Anyone else who names an address is not believed.
    let stranger = "Bearer 0123456789abcdef0123456789abcdeF";
    assert_eq!(send(stranger, inside, "198.51.100.7").await, refused);
}

/// Neither its code nor its refresh token gives a token meanwhile, and both still work once the suspension is lifted.
#[tokio::test]
async fn an_agent_of_a_suspended_user_gets_no_token_until_it_is_lifted() {
    let w = world().await;
    let alice = w.person("alice").await;
    let client_id = register(&w, "Claude Code").await;
    let approve = async || -> (String, String) {
        let (verifier, challenge) = pkce();
        let r = w
            .as_("alice")
            .org(alice.org)
            .post(
                AUTHORIZE,
                json!({
                    "client_id": client_id, "redirect_uri": REDIRECT, "code_challenge": challenge,
                    "code_challenge_method": "S256", "state": "st-1",
                }),
            )
            .await
            .expect(StatusCode::OK);
        let back = url::Url::parse(r.body["redirect_to"].as_str().unwrap()).unwrap();
        let code = back.query_pairs().find(|(n, _)| n == "code").unwrap().1;
        (code.into_owned(), verifier)
    };
    let exchange = async |(code, verifier): &(String, String)| -> Reply {
        token(
            &w,
            &[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("code_verifier", verifier),
                ("redirect_uri", REDIRECT),
                ("client_id", &client_id),
            ],
        )
        .await
    };
    let first = exchange(&approve().await).await.expect(StatusCode::OK);
    let refresh = first.body["refresh_token"].as_str().unwrap();
    let refresh = [("grant_type", "refresh_token"), ("refresh_token", refresh)];
    token(&w, &refresh).await.expect(StatusCode::OK);

    let suspend = "UPDATE users SET suspended_at = now() WHERE id = $1";
    w.exec(suspend, &[alice.id]).await;
    let r = token(&w, &refresh).await.expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], "urn:locksmith:problem:account-suspended");
    let lift = "UPDATE users SET suspended_at = NULL WHERE id = $1";
    w.exec(lift, &[alice.id]).await;
    token(&w, &refresh).await.expect(StatusCode::OK);

    let pending = approve().await;
    w.exec(suspend, &[alice.id]).await;
    let r = exchange(&pending).await.expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], "urn:locksmith:problem:account-suspended");
    w.exec(lift, &[alice.id]).await;
    exchange(&pending).await.expect(StatusCode::OK);
}
