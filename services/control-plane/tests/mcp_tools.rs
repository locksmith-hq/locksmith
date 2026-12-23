//! M1 task 2.2: the hub MCP read tools, over the real `/mcp` route (Streamable HTTP, rmcp) with a
//! mock OIDC issuer and a throwaway `postgres:18` (needs Docker). Covers every read tool, org
//! isolation between two people, typed errors, and that a sentinel secret value never appears in
//! any tool result. Switches (2.3) and audit (2.5) are not tested here.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt as _;
use jsonwebtoken::{Algorithm, EncodingKey, Header as JwtHeader};
use ls_control_plane::app::{self, AppState};
use ls_control_plane::auth::human::{HumanAuth, HumanAuthConfig};
use ls_control_plane::db::PoolSettings;
use ls_control_plane::issuer_admin::{IssuerAdmin, IssuerAdminConfig};
use ls_control_plane::mcp_endpoint::McpEndpoint;
use ls_control_plane::readiness::ReadyFlag;
use ls_envelope::{
    Binding, DataKey, Header, KeyWrapper, SecretKey32, WrapError, WrapKeyId, WrappedDek,
};
use p256::pkcs8::EncodePrivateKey as _;
use serde_json::{Value, json};
use sqlx_core::connection::Connection;
use sqlx_core::query::query;
use sqlx_core::query_scalar::query_scalar;
use tower::ServiceExt;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ISSUER: &str = "https://idp.test/realms/locksmith";
const RESOURCE: &str = "https://hub.test/mcp";
const HOST: &str = "hub.test";
/// The stored secret value of every seeded version. No tool result may contain it.
const SENTINEL: &str = "SENTINEL-7c1f0e9a-secret-value-do-not-echo";
/// Every hub tool, sorted: all on by default (an app gets only what the person authorizes on the Authorize page).
const HUB_TOOLS: [&str; 20] = [
    "create_agent",
    "create_binding",
    "create_environment",
    "create_grant",
    "create_invite",
    "create_mcp_server",
    "create_project",
    "create_secret",
    "explain_block",
    "list_agents",
    "list_bindings",
    "list_grants",
    "list_mcp_servers",
    "list_projects",
    "list_secrets",
    "list_users",
    "read_activity",
    "revoke_grant",
    "update_environment",
    "update_project",
];

struct FakeKms(AtomicU32);

impl KeyWrapper for FakeKms {
    fn wrap(
        &self,
        _dek: &DataKey,
        _binding: &Binding,
    ) -> impl Future<Output = Result<WrappedDek, WrapError>> + Send {
        self.0.fetch_add(1, Ordering::SeqCst);
        let key = WrapKeyId::new("gateway", 1).unwrap();
        let mut blob = Header::v1(key.to_key_id()).encode().to_vec();
        blob.extend_from_slice(&[0x5a; 60]);
        let r = WrappedDek::from_bytes(blob);
        async move { r }
    }

    async fn unwrap(
        &self,
        _wrapped: &WrappedDek,
        _binding: &Binding,
    ) -> Result<SecretKey32, WrapError> {
        Err(WrapError::Denied)
    }
}

struct TestKey(p256::ecdsa::SigningKey);

impl TestKey {
    fn jwk(&self) -> Value {
        let point = self.0.verifying_key().to_sec1_point(false);
        json!({
            "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "k1",
            "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
        })
    }

    /// A token for the person `sub` (verified email unless `verified` is false).
    fn token(&self, sub: &str, verified: bool) -> String {
        self.token_for(sub, verified, None)
    }

    /// As [`Self::token`], issued to the OAuth client `client` (the `azp` claim).
    fn token_for(&self, sub: &str, verified: bool, client: Option<&str>) -> String {
        self.token_at(sub, verified, client, None)
    }

    /// As [`Self::token_for`], with the issuer's `auth_time` (unix seconds) when given.
    fn token_at(
        &self,
        sub: &str,
        verified: bool,
        client: Option<&str>,
        auth_time: Option<u64>,
    ) -> String {
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 600;
        let mut claims = json!({
            "iss": ISSUER, "aud": RESOURCE, "sub": sub, "exp": exp,
            "email": format!("{sub}@example.com"), "email_verified": verified,
        });
        if let Some(c) = client {
            claims["azp"] = json!(c);
        }
        if let Some(t) = auth_time {
            claims["auth_time"] = json!(t);
        }
        let mut header = JwtHeader::new(Algorithm::ES256);
        header.kid = Some("k1".to_owned());
        let der = self.0.to_pkcs8_der().unwrap();
        jsonwebtoken::encode(&header, &claims, &EncodingKey::from_ec_der(der.as_bytes())).unwrap()
    }
}

struct Fixture {
    issuer: MockServer,
    key: TestKey,
    app: Router,
    pg: common::Pg,
}

async fn start() -> Fixture {
    start_with(false).await
}

/// The admin client's secret in the tests that configure one: it must never be logged, audited
/// or returned.
const ADMIN_SECRET: &str = "ADMIN-SECRET-CANARY-3b7d";
const ADMIN_TOKEN: &str = "ADMIN-TOKEN-CANARY-91ac";

/// As [`start`], with the issuer admin client pointed at the mock issuer when `admin` is set.
async fn start_with(admin: bool) -> Fixture {
    start_closable(admin, Arc::default()).await
}

/// As [`start_with`], with workspaces that close to every network when `closed` says so.
async fn start_closable(admin: bool, closed: Arc<common::mcp::Closed>) -> Fixture {
    let server = MockServer::start().await;
    let key = TestKey(p256::ecdsa::SigningKey::from_slice(&[9; 32]).unwrap());
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [key.jwk()] })))
        .mount(&server)
        .await;
    let cfg = HumanAuthConfig {
        issuer: ISSUER.to_owned(),
        audience: "locksmith-api".to_owned(),
        jwks_url: format!("{}/jwks", server.uri()),
    };
    let pg = common::Pg::migrated().await;
    // Dev auth is on only so the test can seed data through the REST API; `/mcp` never uses it.
    let mut state = AppState::new(
        true,
        Arc::new(ReadyFlag::new(true)),
        pg.app_db(PoolSettings::default()),
    )
    .with_kms(Arc::new(FakeKms(AtomicU32::new(0))))
    .with_human_auth(HumanAuth::new(&cfg).unwrap())
    .with_mcp(McpEndpoint::new(&cfg, RESOURCE).unwrap())
    .with_mcp_check(Arc::new(common::mcp::FakeCheck::default()))
    .with_sign_in_policy(closed);
    if admin {
        let admin_cfg = IssuerAdminConfig {
            url: server.uri(),
            realm: "locksmith".to_owned(),
            client_id: "locksmith-control-plane".to_owned(),
            client_secret: ADMIN_SECRET.to_owned().into(),
        };
        state = state.with_issuer_admin(IssuerAdmin::new(&admin_cfg, ISSUER).unwrap());
    }
    Fixture {
        issuer: server,
        key,
        app: app::build(state),
        pg,
    }
}

/// The JSON-RPC message in a Streamable HTTP response (plain JSON or an SSE stream).
fn rpc_message(body: &str) -> Value {
    if let Ok(v) = serde_json::from_str::<Value>(body) {
        return v;
    }
    body.lines()
        .filter_map(|l| l.strip_prefix("data:"))
        .filter_map(|d| serde_json::from_str::<Value>(d.trim()).ok())
        .find(|v| {
            v.get("jsonrpc").is_some() && (v.get("result").is_some() || v.get("error").is_some())
        })
        .unwrap_or_else(|| panic!("no JSON-RPC message in {body}"))
}

/// A person's MCP session: an initialized client with its bearer token.
struct Person {
    app: Router,
    token: String,
    session: Option<String>,
    next_id: u64,
    /// Every response body this person received, for the sentinel scan.
    transcript: Vec<String>,
}

impl Person {
    async fn connect(f: &Fixture, sub: &str) -> Self {
        Self::connect_as(f, sub, None).await
    }

    /// Initialize as the OAuth client `client` (token `azp`), when given.
    async fn connect_as(f: &Fixture, sub: &str, client: Option<&str>) -> Self {
        let mut p = Self {
            app: f.app.clone(),
            token: f.key.token_for(sub, true, client),
            session: None,
            next_id: 1,
            transcript: Vec::new(),
        };
        let init = p
            .send(
                json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "test", "version": "1.0"}}}),
            )
            .await;
        assert_eq!(init.0, StatusCode::OK, "{}", init.1);
        p.session = init.2;
        let (s, _, _) = p
            .send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
        assert!(s.is_success(), "initialized notification: {s}");
        p
    }

    /// A client holding `token`, not yet initialized.
    fn raw(f: &Fixture, token: String) -> Self {
        Self {
            app: f.app.clone(),
            token,
            session: None,
            next_id: 1,
            transcript: Vec::new(),
        }
    }

    /// As [`Self::init_status`], keeping the client (and its session) for further calls.
    async fn init_status_keep(&mut self) -> StatusCode {
        let (s, _, session) = self
            .send(
                json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "test", "version": "1.0"}}}),
            )
            .await;
        self.session = session;
        s
    }

    /// The status of an `initialize` with this token.
    async fn init_status(mut self) -> StatusCode {
        self.send(
            json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "test", "version": "1.0"}}}),
        )
        .await
        .0
    }

    /// A person whose token has an unverified email (no session needed: `initialize` only).
    async fn connect_unverified(f: &Fixture, sub: &str) -> Self {
        let mut p = Self::connect(f, "placeholder-verified").await;
        p.token = f.key.token(sub, false);
        p
    }

    async fn send(&mut self, body: Value) -> (StatusCode, String, Option<String>) {
        let mut b = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(header::HOST, HOST)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token));
        if let Some(s) = &self.session {
            b = b.header("mcp-session-id", s);
        }
        let resp = self
            .app
            .clone()
            .oneshot(b.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let (parts, body) = resp.into_parts();
        let text = String::from_utf8_lossy(&body.collect().await.unwrap().to_bytes()).into_owned();
        self.transcript.push(text.clone());
        let session = parts
            .headers
            .get("mcp-session-id")
            .map(|v| v.to_str().unwrap().to_owned());
        (parts.status, text, session)
    }

    /// A JSON-RPC request; returns the whole response message.
    async fn rpc(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        let (s, text, _) = self
            .send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await;
        assert_eq!(s, StatusCode::OK, "{text}");
        rpc_message(&text)
    }

    async fn list_tools(&mut self) -> Vec<Value> {
        let r = self.rpc("tools/list", json!({})).await;
        r["result"]["tools"].as_array().expect("tools").clone()
    }

    /// Call a tool; returns `(is_error, structuredContent or the error JSON)`. Panics on a protocol error.
    async fn call(&mut self, tool: &str, args: Value) -> (bool, Value) {
        let r = self
            .rpc("tools/call", json!({"name": tool, "arguments": args}))
            .await;
        let result = &r["result"];
        assert!(result.is_object(), "protocol error calling {tool}: {r}");
        let is_error = result["isError"].as_bool().unwrap_or(false);
        if is_error {
            // An error carries its JSON in the text only: clients check structuredContent against
            // the tool's output schema even on an error.
            assert!(
                result["structuredContent"].is_null(),
                "an error with structuredContent: {r}"
            );
            let text = result["content"][0]["text"].as_str().expect("error text");
            let json = text
                .strip_prefix(ls_mcp_server::ERROR_PREFIX)
                .expect("error prefix");
            return (true, serde_json::from_str(json).expect("error JSON"));
        }
        (false, result["structuredContent"].clone())
    }
}

/// Minimal output-schema conformance: object schemas are closed, required keys are present, and
/// arrays recurse into their item schema. (No JSON-schema crate is in the tree.)
fn conforms(schema: &Value, v: &Value, at: &str) {
    match schema["type"].clone() {
        Value::String(t) if t == "object" => {
            let obj = v
                .as_object()
                .unwrap_or_else(|| panic!("{at}: not an object: {v}"));
            let props = schema["properties"].as_object().unwrap();
            for k in schema["required"].as_array().into_iter().flatten() {
                assert!(
                    obj.contains_key(k.as_str().unwrap()),
                    "{at}: missing {k} in {v}"
                );
            }
            for (k, val) in obj {
                let sub = props
                    .get(k)
                    .unwrap_or_else(|| panic!("{at}: field `{k}` is not in the output schema"));
                conforms(sub, val, &format!("{at}.{k}"));
            }
        }
        Value::String(t) if t == "array" => {
            for (i, item) in v
                .as_array()
                .unwrap_or_else(|| panic!("{at}: not an array"))
                .iter()
                .enumerate()
            {
                conforms(&schema["items"], item, &format!("{at}[{i}]"));
            }
        }
        Value::String(t) => {
            let ok = match t.as_str() {
                "string" => v.is_string(),
                "integer" => v.is_i64() || v.is_u64(),
                _ => true,
            };
            assert!(ok, "{at}: {v} is not a {t}");
        }
        Value::Array(types) => {
            let ok = types.iter().any(|t| match t.as_str().unwrap() {
                "null" => v.is_null(),
                "string" => v.is_string(),
                "integer" => v.is_i64() || v.is_u64(),
                _ => true,
            });
            assert!(ok, "{at}: {v} matches none of {types:?}");
        }
        _ => {}
    }
}

/// REST seeding as an org (dev header), for data the tools then read.
struct Seed {
    org: Uuid,
    project: Uuid,
    env: Uuid,
    secret: Uuid,
    agent: Uuid,
    grant: Uuid,
}

async fn rest(f: &Fixture, method: &str, uri: &str, org: Uuid, body: Value) -> Value {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-locksmith-dev-org", org.to_string())
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = f.app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(
        status.is_success(),
        "{method} {uri}: {status} {}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

fn id_of(v: &Value) -> Uuid {
    v["id"].as_str().unwrap().parse().unwrap()
}

/// The workspace a person's first tool call created for them (their first workspace).
async fn first_org(f: &Fixture, sub: &str) -> Uuid {
    let mut c = f.pg.admin().await;
    let org: Uuid = query_scalar("SELECT last_org_id FROM users WHERE subject = $1")
        .bind(sub)
        .fetch_one(&mut c)
        .await
        .unwrap();
    c.close().await.unwrap();
    org
}

/// Project, environment, a secret with two versions (value = [`SENTINEL`]), an agent and a grant.
async fn seed(f: &Fixture, org: Uuid, tag: &str) -> Seed {
    let p = rest(
        f,
        "POST",
        "/v1/projects",
        org,
        json!({"name": format!("proj-{tag}")}),
    )
    .await;
    let project = id_of(&p);
    let e = rest(
        f,
        "POST",
        &format!("/v1/projects/{project}/environments"),
        org,
        json!({"name": "prod"}),
    )
    .await;
    let env = id_of(&e);
    let base = format!("/v1/projects/{project}/environments/{env}/secrets");
    let s = rest(
        f,
        "POST",
        &base,
        org,
        json!({"name": format!("API_KEY_{}", tag.to_uppercase())}),
    )
    .await;
    let secret = id_of(&s);
    for _ in 0..2 {
        rest(
            f,
            "POST",
            &format!("{base}/{secret}/versions"),
            org,
            json!({"value": SENTINEL}),
        )
        .await;
    }
    let a = rest(
        f,
        "POST",
        "/v1/agents",
        org,
        json!({"name": format!("agent-{tag}")}),
    )
    .await;
    let agent = id_of(&a["agent"]);
    let g = rest(
        f,
        "POST",
        &format!("/v1/agents/{agent}/grants"),
        org,
        json!({"secret_id": secret}),
    )
    .await;
    Seed {
        org,
        project,
        env,
        secret,
        agent,
        grant: id_of(&g),
    }
}

/// The id a tool names a row by.
async fn pid(f: &Fixture, table: &str, id: Uuid) -> String {
    f.pg.public_id(table, id).await
}

/// Two people, each with their own seeded org.
async fn two_people() -> (Fixture, Person, Person, Seed, Seed) {
    let f = start().await;
    let mut alice = Person::connect(&f, "alice").await;
    let mut bob = Person::connect(&f, "bob").await;
    // A first call signs the person in and creates their first workspace.
    alice.call("list_projects", json!({})).await;
    bob.call("list_projects", json!({})).await;
    let a = seed(&f, first_org(&f, "alice").await, "a").await;
    let b = seed(&f, first_org(&f, "bob").await, "b").await;
    (f, alice, bob, a, b)
}

#[tokio::test]
async fn mcp_tools_list_has_every_hub_tool_with_real_schemas() {
    let f = start().await;
    let mut p = Person::connect(&f, "alice").await;
    let tools = p.list_tools().await;
    let mut names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    names.sort_unstable();
    assert_eq!(names, HUB_TOOLS);
    for t in &tools {
        assert_eq!(t["inputSchema"]["type"], "object", "{t}");
        assert!(t["inputSchema"]["properties"].is_object(), "{t}");
        assert_eq!(t["outputSchema"]["type"], "object", "{t}");
        assert!(
            t["outputSchema"]["properties"]
                .as_object()
                .is_some_and(|p| !p.is_empty())
        );
        // A client runs a read-only tool without asking its user.
        let name = t["name"].as_str().unwrap();
        let reads = ["list_", "read_", "explain_"]
            .iter()
            .any(|p| name.starts_with(p));
        assert_eq!(t["annotations"]["readOnlyHint"], reads, "{t}");
    }
}

#[tokio::test]
async fn mcp_each_read_tool_returns_the_persons_metadata_and_conforms_to_its_schema() {
    let (f, mut alice, _bob, a, _b) = two_people().await;
    let tools = alice.list_tools().await;
    let schema = |name: &str| -> Value {
        tools.iter().find(|t| t["name"] == name).unwrap()["outputSchema"].clone()
    };

    let (err, out) = alice.call("list_projects", json!({})).await;
    assert!(!err, "{out}");
    conforms(&schema("list_projects"), &out, "list_projects");
    assert_eq!(out["items"].as_array().unwrap().len(), 1);
    let project = &out["items"][0];
    assert_eq!(project["id"], pid(&f, "projects", a.project).await);
    assert_eq!(project["name"], "proj-a");
    // The three a project starts with, then the one this person made.
    let environments = project["environments"].as_array().unwrap();
    let names: Vec<&str> = environments
        .iter()
        .filter_map(|e| e["name"].as_str())
        .collect();
    assert_eq!(names, ["development", "staging", "production", "prod"]);
    assert_eq!(
        environments[3],
        json!({"id": pid(&f, "environments", a.env).await, "name": "prod", "production": false, "authorized": true})
    );

    let args = json!({"project_id": a.project, "environment_id": a.env});
    let (err, out) = alice.call("list_secrets", args).await;
    assert!(!err, "{out}");
    conforms(&schema("list_secrets"), &out, "list_secrets");
    let s = &out["items"][0];
    assert_eq!(s["secret_id"], pid(&f, "secrets", a.secret).await);
    assert_eq!(s["name"], "API_KEY_A");
    assert_eq!(s["latest_version"], 2);
    let versions: Vec<i64> = s["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["version"].as_i64().unwrap())
        .collect();
    assert_eq!(versions, [1, 2]);

    // The ids the tools answer with are the ones they take.
    let args = json!({"project_id": project["id"], "environment_id": environments[3]["id"]});
    let (err, again) = alice.call("list_secrets", args).await;
    assert!(!err, "{again}");
    assert_eq!(again, out);

    let (err, out) = alice.call("list_agents", json!({})).await;
    assert!(!err, "{out}");
    conforms(&schema("list_agents"), &out, "list_agents");
    assert_eq!(
        out["items"][0]["agent_id"],
        pid(&f, "agents", a.agent).await
    );
    assert_eq!(out["items"][0]["name"], "agent-a");

    let (err, out) = alice
        .call("list_grants", json!({"agent_id": a.agent}))
        .await;
    assert!(!err, "{out}");
    conforms(&schema("list_grants"), &out, "list_grants");
    let g = &out["items"][0];
    assert_eq!(g["grant_id"], pid(&f, "agent_grants", a.grant).await);
    assert_eq!(g["secret_id"], pid(&f, "secrets", a.secret).await);
    assert_eq!(g["secret_name"], "API_KEY_A");
    assert_eq!(g["mode"], "relay");

    let (err, out) = alice.call("read_activity", json!({})).await;
    assert!(!err, "{out}");
    conforms(&schema("read_activity"), &out, "read_activity");
    let actions: Vec<&str> = out["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert!(actions.contains(&"agent.created"), "{actions:?}");
    // Newest first.
    let seqs: Vec<i64> = out["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["seq"].as_i64().unwrap())
        .collect();
    assert!(seqs.windows(2).all(|w| w[0] > w[1]), "{seqs:?}");
}

#[tokio::test]
async fn mcp_paging_uses_the_rest_cursor() {
    let (f, mut alice, _bob, a, _b) = two_people().await;
    rest(&f, "POST", "/v1/projects", a.org, json!({"name": "second"})).await;
    let (_, p1) = alice.call("list_projects", json!({"limit": 1})).await;
    assert_eq!(p1["items"].as_array().unwrap().len(), 1);
    let cursor = p1["next_cursor"]
        .as_str()
        .expect("a second page")
        .to_owned();
    let (_, p2) = alice
        .call("list_projects", json!({"limit": 1, "cursor": cursor}))
        .await;
    assert_eq!(p2["items"].as_array().unwrap().len(), 1);
    assert_ne!(p1["items"][0]["id"], p2["items"][0]["id"]);
    assert!(p2["next_cursor"].is_null());
    // The REST bounds apply: limit 0 and a garbage cursor are validation errors, as in the console.
    let (err, out) = alice.call("list_projects", json!({"limit": 0})).await;
    assert!(err);
    assert_eq!(out["error"]["code"], "validation");
    let (err, out) = alice
        .call("list_projects", json!({"cursor": "not-a-cursor"}))
        .await;
    assert!(err);
    assert_eq!(out["error"]["code"], "validation");
}

#[tokio::test]
async fn mcp_a_person_in_org_a_cannot_see_org_b() {
    let (f, mut alice, mut bob, a, b) = two_people().await;
    assert_ne!(a.org, b.org);

    // Lists show only the caller's own org.
    let (_, out) = bob.call("list_projects", json!({})).await;
    assert_eq!(out["items"].as_array().unwrap().len(), 1);
    assert_eq!(out["items"][0]["id"], pid(&f, "projects", b.project).await);
    let (_, out) = bob.call("list_agents", json!({})).await;
    assert_eq!(out["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        out["items"][0]["agent_id"],
        pid(&f, "agents", b.agent).await
    );

    // A's ids are not found for B (the same 404 the console gives), never a leak or a hint.
    let (err, out) = bob
        .call(
            "list_secrets",
            json!({"project_id": a.project, "environment_id": a.env}),
        )
        .await;
    assert!(err);
    assert_eq!(out["error"]["code"], "not-found");
    let (err, out) = bob.call("list_grants", json!({"agent_id": a.agent})).await;
    assert!(err);
    assert_eq!(out["error"]["code"], "not-found");
    // A's public ids get the same answer as one that names nothing.
    for project in [
        pid(&f, "projects", a.project).await,
        "prj_AAAAAAAAAAAAAA".to_owned(),
    ] {
        let args =
            json!({"project_id": project, "environment_id": pid(&f, "environments", a.env).await});
        let (err, out) = bob.call("list_secrets", args).await;
        assert!(err);
        assert_eq!(out["error"]["code"], "not-found");
    }
    // B's own ids work for B and fail for A.
    let (err, _) = alice
        .call(
            "list_secrets",
            json!({"project_id": b.project, "environment_id": b.env}),
        )
        .await;
    assert!(err);

    // Activity is each org's own chain: nothing of A's mentions B's ids and the reverse.
    let (_, act_b) = bob.call("read_activity", json!({})).await;
    let (_, act_a) = alice.call("read_activity", json!({})).await;
    let (act_a, act_b) = (act_a.to_string(), act_b.to_string());
    for needle in [
        b.agent.to_string(),
        b.secret.to_string(),
        b.grant.to_string(),
    ] {
        assert!(!act_a.contains(&needle), "A saw B's {needle}");
    }
    for needle in [
        a.agent.to_string(),
        a.secret.to_string(),
        a.grant.to_string(),
    ] {
        assert!(!act_b.contains(&needle), "B saw A's {needle}");
    }
    // Activity names rows by public id, as the console does.
    let b_agent = f.pg.public_id("agents", b.agent).await;
    assert!(act_b.contains(&b_agent), "{act_b}");
}

#[tokio::test]
async fn mcp_no_tool_result_or_response_contains_a_stored_secret_value() {
    let (_f, mut alice, mut bob, a, b) = two_people().await;
    for p in [&mut alice, &mut bob] {
        p.call("list_projects", json!({})).await;
        p.call("list_agents", json!({})).await;
        p.call("read_activity", json!({"limit": 100})).await;
        p.call("explain_block", json!({"reason": "blocked"})).await;
        // Refused calls do not echo what was sent, even a value passed in a bogus field.
        for (tool, args) in [
            ("no_such_tool", json!({})),
            ("list_projects", json!({"value": SENTINEL})),
        ] {
            let r = p
                .rpc("tools/call", json!({"name": tool, "arguments": args}))
                .await;
            assert!(r["error"].is_object(), "{r}");
        }
    }
    for s in [&a, &b] {
        let p = if s.org == a.org { &mut alice } else { &mut bob };
        p.call(
            "list_secrets",
            json!({"project_id": s.project, "environment_id": s.env}),
        )
        .await;
        p.call("list_grants", json!({"agent_id": s.agent})).await;
    }
    for (who, p) in [("alice", &alice), ("bob", &bob)] {
        assert!(!p.transcript.is_empty());
        for body in &p.transcript {
            assert!(
                !body.contains(SENTINEL),
                "{who} received the sentinel value: {body}"
            );
            // Not even a prefix, or its base64 form.
            assert!(!body.contains(&SENTINEL[..16]), "{who}");
            assert!(!body.contains(&base64::engine::general_purpose::STANDARD.encode(SENTINEL)));
        }
    }
}

#[tokio::test]
async fn mcp_explain_block_explains_a_code_and_never_echoes_input() {
    let f = start().await;
    let mut p = Person::connect(&f, "alice").await;
    let (err, out) = p.call("explain_block", json!({"reason": "no_grant"})).await;
    assert!(!err, "{out}");
    assert_eq!(out["rule"], "no_grant");
    assert!(out["next_step"].as_str().unwrap().contains("human"));
    let (err, out) = p
        .call("explain_block", json!({"reason": "zz SENTINEL-echo"}))
        .await;
    assert!(!err);
    assert!(out["rule"].is_null());
    assert!(!out.to_string().contains("SENTINEL-echo"));
}

#[tokio::test]
async fn mcp_bad_arguments_unknown_and_off_tools_are_protocol_errors() {
    let f = start().await;
    let mut p = Person::connect(&f, "alice").await;
    let calls = [
        ("list_projects", json!({"unexpected": 1})),
        ("list_secrets", json!({})),
        (
            "list_secrets",
            json!({"project_id": "not-a-uuid", "environment_id": Uuid::nil()}),
        ),
        ("list_grants", json!({"agent_id": 5})),
        ("create_project", json!({})),
        // Removed in m2-hub-authorize: unknown now.
        ("pause_agents", json!({})),
        ("no_such_tool", json!({})),
    ];
    for (tool, args) in calls {
        let r = p
            .rpc("tools/call", json!({"name": tool, "arguments": args}))
            .await;
        assert!(r["error"].is_object(), "{tool} {args}: {r}");
        assert!(r["result"].is_null(), "{tool}: {r}");
    }
}

#[tokio::test]
async fn mcp_unverified_email_is_refused_like_the_console() {
    let f = start().await;
    let mut p = Person::connect_unverified(&f, "mallory").await;
    let (err, out) = p.call("list_projects", json!({})).await;
    assert!(err);
    assert_eq!(out["error"]["code"], "email-verification-required");
    // No user or org was created for the unverified identity.
    let mut c = f.pg.admin().await;
    let n: i64 = query_scalar("SELECT count(*) FROM users WHERE subject = 'mallory'")
        .fetch_one(&mut c)
        .await
        .unwrap();
    c.close().await.unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn mcp_an_off_tool_is_hidden_and_refused_and_switches_are_per_org() {
    let (f, mut alice, mut bob, _a, _b) = two_people().await;
    let org_a = first_org(&f, "alice").await;
    let put = |org, tool: &'static str, enabled: bool| {
        let f = &f;
        async move {
            rest(
                f,
                "PUT",
                &format!("/v1/mcp/tools/hub/{tool}"),
                org,
                json!({ "enabled": enabled }),
            )
            .await
        }
    };
    put(org_a, "list_projects", false).await;
    let names: Vec<String> = alice
        .list_tools()
        .await
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    assert!(!names.iter().any(|n| n == "list_projects"), "{names:?}");
    let r = alice
        .rpc(
            "tools/call",
            json!({"name": "list_projects", "arguments": {}}),
        )
        .await;
    assert!(r["error"].is_object(), "off tool must be refused: {r}");
    // Another org keeps the default.
    let (err, _) = bob.call("list_projects", json!({})).await;
    assert!(!err);
    assert!(
        bob.list_tools()
            .await
            .iter()
            .any(|t| t["name"] == "list_projects")
    );
    // Turning it back on lists and runs it again.
    put(org_a, "list_projects", true).await;
    let (err, _) = alice.call("list_projects", json!({})).await;
    assert!(!err);
    // A tool that changes things can be switched off for the whole workspace too.
    put(org_a, "revoke_grant", false).await;
    assert!(
        !alice
            .list_tools()
            .await
            .iter()
            .any(|t| t["name"] == "revoke_grant")
    );
}

#[tokio::test]
async fn mcp_initialize_records_the_client_and_never_unrevokes_it() {
    let f = start().await;
    let _first = Person::connect_as(&f, "alice", Some("client-abc")).await;
    let org = first_org(&f, "alice").await;
    let rows = rest(&f, "GET", "/v1/mcp/clients", org, Value::Null).await;
    let items = rows["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{rows}");
    assert_eq!(items[0]["client_id"], "client-abc");
    assert_eq!(items[0]["client_name"], "test");
    assert_eq!(items[0]["layer"], "hub");
    assert!(items[0]["revoked_at"].is_null());
    // A second initialize (a new session) is the same row.
    let _second = Person::connect_as(&f, "alice", Some("client-abc")).await;
    let rows = rest(&f, "GET", "/v1/mcp/clients", org, Value::Null).await;
    assert_eq!(rows["items"].as_array().unwrap().len(), 1, "{rows}");
    // After a revoke, initializing again keeps the first revoke time.
    let row_id = rows["items"][0]["id"].as_str().unwrap().to_owned();
    let revoked = rest(
        &f,
        "POST",
        &format!("/v1/mcp/clients/{row_id}/revoke"),
        org,
        json!({}),
    )
    .await;
    let third = Person::raw(&f, f.key.token_for("alice", true, Some("client-abc")));
    assert_eq!(third.init_status().await, StatusCode::UNAUTHORIZED);
    let rows = rest(&f, "GET", "/v1/mcp/clients", org, Value::Null).await;
    assert_eq!(rows["items"].as_array().unwrap().len(), 1, "{rows}");
    assert_eq!(rows["items"][0]["revoked_at"], revoked["revoked_at"]);
    // A different client is a different row; a token without a client id records none.
    let _other = Person::connect_as(&f, "alice", Some("client-xyz")).await;
    let _none = Person::connect(&f, "alice").await;
    let rows = rest(&f, "GET", "/v1/mcp/clients", org, Value::Null).await;
    assert_eq!(rows["items"].as_array().unwrap().len(), 2, "{rows}");
}

#[tokio::test]
async fn mcp_mutating_tools_work_only_when_switched_on_and_stay_in_the_callers_org() {
    let (f, mut alice, mut bob, a, _b) = two_people().await;
    for (who, org) in [
        ("alice", first_org(&f, "alice").await),
        ("bob", first_org(&f, "bob").await),
    ] {
        let _ = who;
        for tool in ["revoke_grant"] {
            rest(
                &f,
                "PUT",
                &format!("/v1/mcp/tools/hub/{tool}"),
                org,
                json!({"enabled": true}),
            )
            .await;
        }
    }
    // Another org's grant is the same 404 the console gives, and it survives the attempt.
    let (err, out) = bob.call("revoke_grant", json!({"grant_id": a.grant})).await;
    assert!(err);
    assert_eq!(out["error"]["code"], "not-found");
    let (_, out) = alice
        .call("list_grants", json!({"agent_id": a.agent}))
        .await;
    assert_eq!(out["items"].as_array().unwrap().len(), 1);

    let grant = pid(&f, "agent_grants", a.grant).await;
    // The owner revokes it; the result matches the registered output schema.
    let (err, out) = alice.call("revoke_grant", json!({"grant_id": grant})).await;
    assert!(!err, "{out}");
    let tools = alice.list_tools().await;
    let schema =
        tools.iter().find(|t| t["name"] == "revoke_grant").unwrap()["outputSchema"].clone();
    conforms(&schema, &out, "revoke_grant");
    assert_eq!(out["grant_id"], grant);
    let (_, out) = alice
        .call("list_grants", json!({"agent_id": a.agent}))
        .await;
    assert!(out["items"].as_array().unwrap().is_empty());
    let (err, out) = alice
        .call("revoke_grant", json!({"grant_id": a.grant}))
        .await;
    assert!(err);
    assert_eq!(out["error"]["code"], "not-found");
}

/// `(kind, actor, target, outcome, attrs)` of every ledger row of `kind`, oldest first.
async fn ledger(f: &Fixture, kind: &str) -> Vec<(String, String, String, String)> {
    let mut c = f.pg.admin().await;
    let rows: Vec<(String, String, String, String)> = sqlx_core::query_as::query_as(
        "SELECT actor, COALESCE(target, ''), outcome, attrs::text FROM audit_events \
         WHERE kind = $1 ORDER BY seq",
    )
    .bind(kind)
    .fetch_all(&mut c)
    .await
    .unwrap();
    c.close().await.unwrap();
    rows
}

#[tokio::test]
async fn mcp_every_call_is_audited_denied_ones_too_and_arguments_are_never_recorded() {
    let f = start().await;
    let mut alice = Person::connect(&f, "alice").await;
    let canary = "ARG-CANARY-5e1d-do-not-record";

    // Allowed, off (the workspace switched revoke_grant off), unknown, bad arguments, and a failed read.
    let (err, _) = alice.call("list_projects", json!({})).await;
    assert!(!err);
    // The first call created the person and the org.
    let org = first_org(&f, "alice").await;
    rest(
        &f,
        "PUT",
        "/v1/mcp/tools/hub/revoke_grant",
        org,
        json!({"enabled": false}),
    )
    .await;
    for (tool, args) in [
        (
            "revoke_grant",
            json!({"grant_id": Uuid::nil(), "note": canary}),
        ),
        ("no_such_tool", json!({"password": canary})),
        ("list_grants", json!({"agent_id": canary})),
    ] {
        let r = alice
            .rpc("tools/call", json!({"name": tool, "arguments": args}))
            .await;
        assert!(r["error"].is_object(), "{tool}: {r}");
    }
    let (err, _) = alice
        .call("list_grants", json!({"agent_id": Uuid::new_v4()}))
        .await;
    // An unknown agent lists nothing or 404s; either way it is a recorded call.
    let _ = err;

    let rows = ledger(&f, "mcp.call").await;
    let user = {
        let mut c = f.pg.admin().await;
        let id: Uuid = query_scalar("SELECT id FROM users WHERE subject = 'alice'")
            .fetch_one(&mut c)
            .await
            .unwrap();
        c.close().await.unwrap();
        format!("user:{id}")
    };
    assert_eq!(rows.len(), 5, "{rows:?}");
    for (actor, target, _, attrs) in &rows {
        assert_eq!(actor, &user);
        assert_eq!(target, &format!("org:{org}"));
        assert!(attrs.contains("hub"), "layer missing: {attrs}");
    }
    let has = |i: usize, outcome: &str, tool: &str, reason: Option<&str>| {
        let (_, _, o, attrs) = &rows[i];
        assert_eq!(o, outcome, "row {i}: {rows:?}");
        assert!(attrs.contains(tool), "row {i} tool {tool}: {attrs}");
        if let Some(r) = reason {
            assert!(attrs.contains(r), "row {i} reason {r}: {attrs}");
        }
    };
    has(0, "ok", "list_projects", None);
    // A denied call is recorded, with the typed reason.
    has(1, "denied", "revoke_grant", Some("tool_off"));
    has(2, "denied", "unknown", Some("unknown_tool"));
    has(3, "error", "list_grants", Some("invalid_arguments"));

    // Nothing the client sent (tool name of an unknown tool, argument names or values) is stored.
    let mut c = f.pg.admin().await;
    let all: String = query_scalar("SELECT string_agg(t::text, E'\n') FROM audit_events t")
        .fetch_one(&mut c)
        .await
        .unwrap();
    c.close().await.unwrap();
    for leaked in [canary, "no_such_tool", "password"] {
        assert!(!all.contains(leaked), "ledger contains {leaked}");
    }
}

#[tokio::test]
async fn mcp_revoke_grant_is_attributed_to_the_person_and_the_call_is_audited() {
    let (f, mut alice, _bob, a, _b) = two_people().await;
    let org = first_org(&f, "alice").await;
    rest(
        &f,
        "PUT",
        "/v1/mcp/tools/hub/revoke_grant",
        org,
        json!({"enabled": true}),
    )
    .await;
    let (err, out) = alice
        .call("revoke_grant", json!({"grant_id": a.grant}))
        .await;
    assert!(!err, "{out}");
    let revoked = ledger(&f, "grant.revoked").await;
    assert_eq!(revoked.len(), 1, "{revoked:?}");
    assert!(revoked[0].0.starts_with("user:"), "{revoked:?}");
    assert_ne!(revoked[0].0, "service:dev_auth");
    let calls = ledger(&f, "mcp.call").await;
    let row = calls
        .iter()
        .find(|r| r.3.contains("revoke_grant"))
        .expect("revoke_grant call recorded");
    assert_eq!(row.2, "ok");
    assert_eq!(row.0, revoked[0].0);
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test]
async fn mcp_revoking_again_after_a_new_sign_in_cuts_that_sign_in_off() {
    let f = start().await;
    let token = |at: u64| {
        f.key
            .token_at("alice", true, Some("client-again"), Some(at))
    };
    let mut first = Person::raw(&f, token(now_secs() - 60));
    assert_eq!(first.init_status_keep().await, StatusCode::OK);
    let org = first_org(&f, "alice").await;
    let rows = rest(&f, "GET", "/v1/mcp/clients", org, Value::Null).await;
    let row_id = rows["items"][0]["id"].as_str().unwrap().to_owned();
    let path = format!("/v1/mcp/clients/{row_id}/revoke");
    rest(&f, "POST", &path, org, json!({})).await;
    // A sign-in after the first revoke is let through.
    let signed_in_again = now_secs() + 1;
    tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
    assert_eq!(
        Person::raw(&f, token(signed_in_again)).init_status().await,
        StatusCode::OK
    );
    // Revoking again moves the cut-off forward: that sign-in is now refused too.
    rest(&f, "POST", &path, org, json!({})).await;
    assert_eq!(
        Person::raw(&f, token(signed_in_again)).init_status().await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn mcp_a_revoked_client_is_refused_on_the_next_call_and_on_a_fresh_initialize() {
    let f = start().await;
    let signed_in = now_secs() - 60;
    let token = |client: &str, at: Option<u64>| f.key.token_at("alice", true, Some(client), at);
    // Connect with an issued-before-revoke token.
    let mut client = Person::raw(&f, token("client-abc", Some(signed_in)));
    assert_eq!(client.init_status_keep().await, StatusCode::OK);
    let (s, _, _) = client
        .send(json!({"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}}))
        .await;
    assert_eq!(s, StatusCode::OK);
    let org = first_org(&f, "alice").await;
    let rows = rest(&f, "GET", "/v1/mcp/clients", org, Value::Null).await;
    let row_id = rows["items"][0]["id"].as_str().unwrap().to_owned();
    // Another client of the same person, to prove the revoke is per client.
    let other = Person::connect_as(&f, "alice", Some("client-other")).await;
    let revoked = rest(
        &f,
        "POST",
        &format!("/v1/mcp/clients/{row_id}/revoke"),
        org,
        json!({}),
    )
    .await;
    let revoked_secs = time::OffsetDateTime::parse(
        revoked["revoked_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap()
    .unix_timestamp() as u64;
    // The next call on the live session is refused with 401 and a challenge.
    let (s, _, _) = client
        .send(json!({"jsonrpc": "2.0", "id": 6, "method": "tools/list", "params": {}}))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // So is a fresh initialize with the same (older) token, and with a token that has no auth_time.
    let same = Person::raw(&f, token("client-abc", Some(signed_in)));
    assert_eq!(same.init_status().await, StatusCode::UNAUTHORIZED);
    let none = Person::raw(&f, token("client-abc", None));
    assert_eq!(none.init_status().await, StatusCode::UNAUTHORIZED);
    // Opening another workspace in the console moves where her calls act (decision WA-2): the revoke still holds
    // there, and no fresh, unrevoked row is made for the client.
    let mut c = f.pg.admin().await;
    let elsewhere: Uuid = query_scalar(
        "WITH o AS (INSERT INTO orgs (name) VALUES ('Elsewhere') RETURNING id), \
              m AS (INSERT INTO memberships (org_id, user_id, role) \
                    SELECT o.id, u.id, 'owner' FROM o, users u WHERE u.subject = 'alice' RETURNING org_id) \
         UPDATE users SET last_org_id = (SELECT org_id FROM m) WHERE subject = 'alice' RETURNING last_org_id",
    )
    .fetch_one(&mut c)
    .await
    .unwrap();
    c.close().await.unwrap();
    let moved = Person::raw(&f, token("client-abc", Some(signed_in)));
    assert_eq!(moved.init_status().await, StatusCode::UNAUTHORIZED);
    let there = rest(&f, "GET", "/v1/mcp/clients", elsewhere, Value::Null).await;
    assert!(
        there["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["client_id"] != "client-abc"),
        "{there}"
    );
    let mut c = f.pg.admin().await;
    query("UPDATE users SET last_org_id = $1 WHERE subject = 'alice'")
        .bind(org)
        .execute(&mut c)
        .await
        .unwrap();
    c.close().await.unwrap();
    // The person's other client and another person with the same client id are unaffected.
    let mut other = other;
    assert!(!other.list_tools().await.is_empty());
    let bob = Person::raw(&f, f.key.token_at("bob", true, Some("client-abc"), None));
    assert_eq!(bob.init_status().await, StatusCode::OK);
    // A sign-in in the same second as the revoke but before it (revoked_at has microseconds) is
    // still old; only a sign-in after the revoke is let through. The row stays revoked.
    let same_second = Person::raw(&f, token("client-abc", Some(revoked_secs)));
    assert_eq!(same_second.init_status().await, StatusCode::UNAUTHORIZED);
    let fresh = Person::raw(&f, token("client-abc", Some(now_secs() + 5)));
    assert_eq!(fresh.init_status().await, StatusCode::OK);
    let rows = rest(&f, "GET", "/v1/mcp/clients", org, Value::Null).await;
    let row = rows["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["client_id"] == "client-abc")
        .unwrap();
    assert!(!row["revoked_at"].is_null(), "{rows}");
}

/// Mount the issuer's token endpoint (answering `token_status`) and the consent delete
/// (answering `delete_status`).
async fn mount_issuer_admin(f: &Fixture, token_status: u16, delete_status: u16) {
    let token = if token_status == 200 {
        ResponseTemplate::new(200)
            .set_body_json(json!({"access_token": ADMIN_TOKEN, "token_type": "Bearer"}))
    } else {
        ResponseTemplate::new(token_status).set_body_string(ADMIN_TOKEN)
    };
    Mock::given(method("POST"))
        .and(path("/realms/locksmith/protocol/openid-connect/token"))
        .respond_with(token)
        .mount(&f.issuer)
        .await;
    Mock::given(method("DELETE"))
        .and(path(
            "/admin/realms/locksmith/users/alice/consents/client-abc",
        ))
        .respond_with(ResponseTemplate::new(delete_status).set_body_string(ADMIN_TOKEN))
        .mount(&f.issuer)
        .await;
}

/// Requests the mock issuer received on its admin and token endpoints.
async fn admin_requests(f: &Fixture) -> Vec<wiremock::Request> {
    f.issuer
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.url.path().starts_with("/admin/") || r.url.path().starts_with("/realms/"))
        .collect()
}

/// Connect `alice` as `client-abc` and revoke that client; returns `(org, revoked_client)`.
async fn revoke_alices_client(f: &Fixture) -> (Uuid, Value) {
    let _alice = Person::connect_as(f, "alice", Some("client-abc")).await;
    let org = first_org(f, "alice").await;
    let rows = rest(f, "GET", "/v1/mcp/clients", org, Value::Null).await;
    let row_id = rows["items"][0]["id"].as_str().unwrap().to_owned();
    let revoked = rest(
        f,
        "POST",
        &format!("/v1/mcp/clients/{row_id}/revoke"),
        org,
        json!({}),
    )
    .await;
    (org, revoked)
}

#[tokio::test]
async fn mcp_revoke_deletes_the_persons_consent_at_the_issuer_and_audits_it() {
    let f = start_with(true).await;
    mount_issuer_admin(&f, 200, 204).await;
    let (_, revoked) = revoke_alices_client(&f).await;
    assert!(revoked["revoked_at"].is_string(), "{revoked}");
    let reqs = admin_requests(&f).await;
    assert_eq!(reqs.len(), 2, "{reqs:?}");
    // The admin client signs in with its own credentials, then deletes with the access token.
    assert_eq!(reqs[0].method.as_str(), "POST");
    let basic = reqs[0]
        .headers
        .get("authorization")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(basic.starts_with("Basic "), "client authentication");
    assert_eq!(reqs[1].method.as_str(), "DELETE");
    assert_eq!(
        reqs[1]
            .headers
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap(),
        format!("Bearer {ADMIN_TOKEN}")
    );
    // One event, outcome ok, no reason, nothing from the issuer.
    let events = ledger(&f, "mcp.issuer_revoke").await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].2, "ok");
    assert!(!events[0].3.contains(ADMIN_TOKEN) && !events[0].3.contains(ADMIN_SECRET));
    // The revoke is enforced by the database rule whatever the issuer does.
    let again = Person::raw(&f, f.key.token_at("alice", true, Some("client-abc"), None));
    assert_eq!(again.init_status().await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn mcp_revoke_still_succeeds_and_holds_when_the_issuer_call_fails() {
    for (token_status, delete_status, reason) in [
        (200, 500, "issuer_admin_delete"),
        (200, 403, "issuer_admin_delete"),
        (401, 204, "issuer_admin_token"),
    ] {
        let f = start_with(true).await;
        mount_issuer_admin(&f, token_status, delete_status).await;
        let (org, revoked) = revoke_alices_client(&f).await;
        // The API answered success with the revoked row, and the row is revoked.
        assert!(revoked["revoked_at"].is_string(), "{revoked}");
        let rows = rest(&f, "GET", "/v1/mcp/clients", org, Value::Null).await;
        assert_eq!(rows["items"][0]["revoked_at"], revoked["revoked_at"]);
        // The next call and a fresh initialize are refused (the issuer step is not the control).
        let again = Person::raw(&f, f.key.token_at("alice", true, Some("client-abc"), None));
        assert_eq!(again.init_status().await, StatusCode::UNAUTHORIZED);
        // The failure is an audit event with outcome error and a static reason only.
        let events = ledger(&f, "mcp.issuer_revoke").await;
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].2, "error");
        assert!(events[0].3.contains(reason), "{events:?}");
        for banned in [ADMIN_TOKEN, ADMIN_SECRET, "alice"] {
            assert!(!events[0].3.contains(banned), "{banned} in {events:?}");
        }
    }
}

#[tokio::test]
async fn mcp_revoke_of_an_unreachable_issuer_still_succeeds() {
    let f = start_with(true).await;
    // Nothing mounted: the mock answers 404 to the token request.
    let (_, revoked) = revoke_alices_client(&f).await;
    assert!(revoked["revoked_at"].is_string(), "{revoked}");
    let events = ledger(&f, "mcp.issuer_revoke").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].2, "error");
}

#[tokio::test]
async fn mcp_revoke_skips_the_issuer_when_no_admin_client_is_configured() {
    let f = start().await;
    mount_issuer_admin(&f, 200, 204).await;
    let (_, revoked) = revoke_alices_client(&f).await;
    assert!(revoked["revoked_at"].is_string(), "{revoked}");
    assert!(admin_requests(&f).await.is_empty(), "no issuer call");
    assert!(ledger(&f, "mcp.issuer_revoke").await.is_empty());
}

#[tokio::test]
async fn mcp_a_user_who_asks_for_an_email_code_is_sent_to_the_console_first() {
    let f = start().await;
    let mut alice = Person::connect(&f, "alice").await;
    let (err, _) = alice.call("list_projects", json!({})).await;
    assert!(!err);
    let mut c = f.pg.admin().await;
    sqlx_core::query::query("UPDATE users SET email_code_on = true WHERE subject = 'alice'")
        .execute(&mut c)
        .await
        .unwrap();
    let (err, out) = alice.call("list_projects", json!({})).await;
    assert!(err);
    assert_eq!(out["error"]["code"], "second-step-required");
    assert!(
        out.to_string().contains("enter the code we email you"),
        "the agent is told where to enter it: {out}"
    );
    sqlx_core::query::query("UPDATE users SET email_code_on = false WHERE subject = 'alice'")
        .execute(&mut c)
        .await
        .unwrap();
    c.close().await.unwrap();
    let (err, _) = alice.call("list_projects", json!({})).await;
    assert!(!err);
}

#[tokio::test]
async fn mcp_a_wrong_argument_is_named_and_names_follow_the_consoles_rules() {
    let f = start().await;
    let mut p = Person::connect(&f, "alice").await;
    for (tool, args, says) in [
        (
            "list_grants",
            json!({"agent_id": "prj_AAAAAAAAAAAAAA"}),
            "`agent_id` takes an id (agt_...)",
        ),
        ("list_grants", json!({}), "missing field `agent_id`"),
        (
            "create_project",
            json!({"title": "x", "name": "x"}),
            "unknown argument, expected",
        ),
    ] {
        let r = p
            .rpc("tools/call", json!({"name": tool, "arguments": args}))
            .await;
        let message = r["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains(says), "{r}");
        assert!(
            !message.contains("prj_A") && !message.contains("title"),
            "{r}"
        );
    }
    p.call("list_projects", json!({})).await;
    let org = first_org(&f, "alice").await;
    for tool in ["create_project", "create_secret"] {
        let path = format!("/v1/mcp/tools/hub/{tool}");
        rest(&f, "PUT", &path, org, json!({"enabled": true})).await;
    }
    let (err, out) = p.call("create_project", json!({"name": "My App"})).await;
    assert!(err);
    assert_eq!(out["error"]["code"], "validation");
    let (err, out) = p.call("create_project", json!({"name": "my-app"})).await;
    assert!(!err, "{out}");
    let (_, list) = p.call("list_projects", json!({})).await;
    let env = &list["items"][0]["environments"][0]["id"];
    let secret =
        |name: &str| json!({"project_id": out["project_id"], "environment_id": env, "name": name});
    let (err, bad) = p.call("create_secret", secret("api key")).await;
    assert!(err);
    assert_eq!(bad["error"]["code"], "validation");
    let (err, good) = p.call("create_secret", secret("API_KEY")).await;
    assert!(!err, "{good}");
}

/// An agent set up end to end from an AI tool: added, given a secret, the secret bound to a site. Nothing it answers
/// signs anyone in, and a production secret stays with the console.
#[tokio::test]
async fn mcp_an_agent_is_set_up_without_its_key_and_never_with_a_production_secret() {
    let (f, mut alice, mut bob, a, _b) = two_people().await;
    let tools = alice.list_tools().await;
    let schema =
        |name: &str| tools.iter().find(|t| t["name"] == name).unwrap()["outputSchema"].clone();
    let (err, agent) = alice.call("create_agent", json!({"name": "nightly"})).await;
    assert!(!err, "{agent}");
    conforms(&schema("create_agent"), &agent, "create_agent");
    assert!(!agent.to_string().contains("lse_"), "{agent}");

    let place = json!({"project_id": a.project, "environment_id": a.env, "secret_id": a.secret});
    let with = |extra: Value| {
        let mut v = place.clone();
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        v
    };
    let give = with(json!({"agent_id": agent["agent_id"]}));
    let (err, grant) = alice.call("create_grant", give.clone()).await;
    assert!(!err, "{grant}");
    conforms(&schema("create_grant"), &grant, "create_grant");
    let bind = with(json!({"name": "example", "origin": "https://api.example.com"}));
    let (err, binding) = alice.call("create_binding", bind.clone()).await;
    assert!(!err, "{binding}");
    conforms(&schema("create_binding"), &binding, "create_binding");
    assert_eq!(binding["header"], "Authorization");
    let (_, list) = alice.call("list_bindings", json!({})).await;
    conforms(&schema("list_bindings"), &list, "list_bindings");
    assert_eq!(list["items"][0], binding);

    // Out of range, and another workspace's secret.
    let long = with(json!({"agent_id": agent["agent_id"], "expires_in_days": 366}));
    let (err, out) = alice.call("create_grant", long).await;
    assert!(err && out["error"]["status"] == 400, "{out}");
    let (err, out) = bob.call("create_binding", bind.clone()).await;
    assert!(err && out["error"]["status"] == 404, "{out}");

    // Production and restricted secrets, even for the workspace's owner.
    for guard in [
        "UPDATE environments SET production = true WHERE id = $1",
        "UPDATE environments SET production = false, restricted = true WHERE id = $1",
    ] {
        let mut c = f.pg.admin().await;
        query(guard).bind(a.env).execute(&mut c).await.unwrap();
        c.close().await.unwrap();
        for (tool, args) in [
            ("create_grant", give.clone()),
            ("create_binding", bind.clone()),
            (
                "create_mcp_server",
                with(
                    json!({"slug": "tools", "name": "Tools", "url": "https://mcp.example.com/mcp"}),
                ),
            ),
        ] {
            let (err, out) = alice.call(tool, args).await;
            assert!(err && out["error"]["status"] == 403, "{tool} {out}");
        }
    }

    let (_, users) = alice.call("list_users", json!({})).await;
    conforms(&schema("list_users"), &users, "list_users");
    assert_eq!(users["items"][0]["email"], "alice@example.com");
    let (_, servers) = alice.call("list_mcp_servers", json!({})).await;
    conforms(&schema("list_mcp_servers"), &servers, "list_mcp_servers");
    // No email leaves this server, so there is no link to pass on: nothing is made.
    let (err, out) = alice
        .call("create_invite", json!({"email": "new@example.com"}))
        .await;
    assert!(err && out["error"]["status"] == 409, "{out}");
    let count: i64 = {
        let mut c = f.pg.admin().await;
        let n = query_scalar("SELECT count(*) FROM invites")
            .fetch_one(&mut c)
            .await
            .unwrap();
        c.close().await.unwrap();
        n
    };
    assert_eq!(count, 0);
}

/// The app that may not touch a production secret may not take the production mark off first either.
#[tokio::test]
async fn mcp_an_app_never_unmarks_production() {
    let (_f, mut alice, _bob, a, _b) = two_people().await;
    let env = |extra: Value| {
        let mut v = json!({"project_id": a.project, "environment_id": a.env});
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        v
    };
    // Not production yet: saying so changes nothing.
    let (err, out) = alice
        .call(
            "update_environment",
            env(json!({"name": "stage", "production": false})),
        )
        .await;
    assert!(!err && out["production"] == false, "{out}");
    let (err, out) = alice
        .call("update_environment", env(json!({"production": true})))
        .await;
    assert!(!err && out["production"] == true, "{out}");
    let (err, out) = alice
        .call(
            "update_environment",
            env(json!({"name": "live", "production": false})),
        )
        .await;
    assert!(err && out["error"]["status"] == 403, "{out}");
    let (err, out) = alice
        .call("update_environment", env(json!({"name": "live"})))
        .await;
    assert!(!err && out["production"] == true, "{out}");
    let give = env(json!({"secret_id": a.secret, "agent_id": a.agent}));
    let (err, out) = alice.call("create_grant", give).await;
    assert!(err && out["error"]["status"] == 403, "{out}");
}

#[tokio::test]
async fn mcp_a_server_follows_the_secrets_newest_version() {
    let (f, mut alice, _bob, a, _b) = two_people().await;
    let (err, out) = alice
        .call(
            "create_mcp_server",
            json!({"slug": "tools", "name": "Tools", "url": "https://mcp.example.com/mcp",
                   "project_id": a.project, "environment_id": a.env, "secret_id": a.secret}),
        )
        .await;
    assert!(!err, "{out}");
    let mut c = f.pg.admin().await;
    let version: Option<i32> =
        query_scalar("SELECT secret_version FROM mcp_servers WHERE secret_id = $1")
            .bind(a.secret)
            .fetch_one(&mut c)
            .await
            .unwrap();
    c.close().await.unwrap();
    assert_eq!(version, None);
}

#[tokio::test]
async fn a_users_own_token_is_refused_from_a_network_their_workspace_is_closed_to() {
    let closed = Arc::new(common::mcp::Closed::default());
    let f = start_closable(false, closed.clone()).await;
    let mut p = Person::connect_as(&f, "ada", Some("laptop")).await;
    let (refused, body) = p.call("list_projects", json!({})).await;
    assert!(!refused, "{body}");

    // The same session, once the workspace closes. The app is told why, not to sign in again.
    closed.0.store(true, Ordering::SeqCst);
    let (refused, body) = p.call("list_projects", json!({})).await;
    assert!(refused, "{body}");
    assert!(body.to_string().contains("network"), "{body}");
    let list = p.rpc("tools/list", json!({})).await;
    let why = list["error"]["message"].as_str().unwrap_or_default();
    assert!(why.contains("network"), "{list}");
}
