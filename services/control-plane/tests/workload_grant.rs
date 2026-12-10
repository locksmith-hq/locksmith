//! Workload Authorization Grants at `/v1/oauth/token` (roadmap design workload-authorization-grant,
//! slice W1) against a wiremock stub platform issuer and a throwaway `postgres:18` container
//! (testcontainers; needs Docker).
//!
//! A `wag` workload identity trusts a platform issuer; the platform's agent posts a signed grant
//! (`typ: oauth-wag+jwt`) with `resource` and gets the mapped agent's ordinary agent token, with no
//! refresh token. Covered: metadata, the happy path and the ledger, single use, the WAG claim rules
//! (`typ`, one `aud`, `jti`, lifetime), `resource`, unknown issuers, conditions, two workspaces and
//! `aud_tenant`, the console route for a `wag` identity, and that a `wag` identity is not usable at
//! `/v1/workload-tokens`.

mod common;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use ls_control_plane::agent_token::{AUDIENCE, AgentTokenSigner, JwkSet, verify};
use ls_control_plane::app::{self, AgentOAuth, AppState};
use ls_control_plane::auth::abuse::AbuseLimits;
use ls_control_plane::auth::external::{DEFAULT_MAX_LIFETIME, ExternalVerifier};
use ls_control_plane::auth::issuers::{IssuerAccess, IssuerRegistry};
use ls_control_plane::db::{PoolSettings, sql};
use ls_control_plane::readiness::ReadyFlag;
use ls_control_plane::workload::encode_handle;
use p256::pkcs8::EncodePrivateKey as _;
use serde_json::{Value, json};
use sqlx_core::connection::Connection;
use tower::ServiceExt;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zeroize::Zeroizing;

// Test-only values.
const ISSUER: &str = "https://gw.example/v1/oauth";
const RESOURCE: &str = "https://gw.example/mcp";
const GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const DEV: IssuerAccess = IssuerAccess {
    allow_private_hosts: true,
};

struct TestKey {
    kid: String,
    signing: p256::ecdsa::SigningKey,
}

impl TestKey {
    fn new(kid: &str, seed: u8) -> Self {
        Self {
            kid: kid.to_owned(),
            signing: p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap(),
        }
    }

    fn jwk(&self) -> Value {
        let point = self.signing.verifying_key().to_sec1_point(false);
        json!({
            "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": self.kid,
            "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
        })
    }

    fn sign(&self, typ: Option<&str>, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.kid.clone());
        header.typ = typ.map(str::to_owned);
        let der = self.signing.to_pkcs8_der().unwrap();
        jsonwebtoken::encode(&header, claims, &EncodingKey::from_ec_der(der.as_bytes())).unwrap()
    }

    fn wag(&self, claims: &Value) -> String {
        self.sign(Some("oauth-wag+jwt"), claims)
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A stub platform issuer: discovery plus one JWKS.
async fn stub_issuer(key: &TestKey) -> MockServer {
    let server = MockServer::start().await;
    let url = server.uri();
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": url, "jwks_uri": format!("{url}/jwks"),
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [key.jwk()] })))
        .mount(&server)
        .await;
    server
}

/// Grant claims in the shape one platform issues. `nickname` is a canary: never recorded.
fn grant_claims(issuer: &str, agent: &str) -> Value {
    let t = now();
    json!({
        "iss": issuer,
        "sub": format!("wimse://idp.example/issuers/iss_a/agent/{agent}"),
        "aud": [ISSUER],
        "iat": t, "nbf": t - 15, "exp": t + 45,
        "jti": Uuid::new_v4().to_string(),
        "tenant": "iss_a", "workspace": "wrkspc_1", "agent_id": agent,
        "platform": "managed_agents", "nickname": "canary-nickname", "scope": "tickets:read",
    })
}

struct Reply {
    status: StatusCode,
    body: Value,
    raw: String,
}

async fn send(app: &Router, req: Request<Body>) -> Reply {
    let resp = app.clone().oneshot(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    Reply {
        status: parts.status,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        raw: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    org: Option<Uuid>,
    body: Option<Value>,
) -> Reply {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(o) = org {
        b = b.header("x-locksmith-dev-org", o.to_string());
    }
    let req = match body {
        Some(v) => b
            .header("content-type", "application/json")
            .body(Body::from(v.to_string())),
        None => b.body(Body::empty()),
    }
    .unwrap();
    send(app, req).await
}

async fn token(app: &Router, pairs: &[(&str, &str)]) -> Reply {
    let form = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    let req = Request::builder()
        .method("POST")
        .uri("/v1/oauth/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    send(app, req).await
}

async fn present(app: &Router, assertion: &str) -> Reply {
    token(
        app,
        &[
            ("grant_type", GRANT),
            ("assertion", assertion),
            ("resource", RESOURCE),
        ],
    )
    .await
}

fn state(db: ls_control_plane::db::Database) -> AppState {
    AppState::new(true, Arc::new(ReadyFlag::new(true)), db)
        .with_workload_limits(AbuseLimits::default())
        .with_agent_signer(AgentTokenSigner::from_seed(Zeroizing::new([0x5a; 32])).unwrap())
        .with_agent_oauth(AgentOAuth::new("https://console.example", Some(ISSUER)))
        .with_workload_verifier(ExternalVerifier::new(
            IssuerRegistry::new(DEV).unwrap(),
            DEFAULT_MAX_LIFETIME,
        ))
}

struct World {
    pg: common::Pg,
    app: Router,
    key: TestKey,
    issuer: MockServer,
}

impl World {
    async fn start() -> Self {
        let pg = common::Pg::migrated().await;
        let app = app::build(state(pg.app_db(PoolSettings::default())));
        let key = TestKey::new("k1", 9);
        let issuer = stub_issuer(&key).await;
        Self {
            pg,
            app,
            key,
            issuer,
        }
    }

    fn iss(&self) -> String {
        self.issuer.uri()
    }

    /// A new workspace with one agent: `(org, org public id, agent)`.
    async fn workspace(&self, name: &str) -> (Uuid, String, Uuid) {
        let r = call(
            &self.app,
            "POST",
            "/v1/orgs",
            None,
            Some(json!({ "name": name })),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
        let public = r.body["id"].as_str().unwrap().to_owned();
        let org = self.pg.internal_id(&public).await;
        let a = call(
            &self.app,
            "POST",
            "/v1/agents",
            Some(org),
            Some(json!({ "name": format!("{name} agent") })),
        )
        .await;
        assert_eq!(a.status, StatusCode::CREATED, "{}", a.raw);
        let agent = self
            .pg
            .internal_id(a.body["agent"]["id"].as_str().unwrap())
            .await;
        (org, public, agent)
    }

    /// A `wag` registration of the stub issuer (plain http on loopback, so inserted as the
    /// superuser: the table stores https issuers only).
    async fn register(&self, org: Uuid, agent: Uuid, name: &str, conditions: Value) -> Uuid {
        self.register_as(org, agent, name, conditions, "shared")
            .await
    }

    /// [`Self::register`] in `mode` (`shared` or `per_agent`).
    async fn register_as(
        &self,
        org: Uuid,
        agent: Uuid,
        name: &str,
        conditions: Value,
        mode: &str,
    ) -> Uuid {
        let policy = Uuid::now_v7();
        let mut c = self.pg.admin().await;
        sql::query("ALTER TABLE workload_identities DROP CONSTRAINT IF EXISTS workload_identities_issuer_check")
            .execute(&mut c)
            .await
            .unwrap();
        sql::query(
            "INSERT INTO workload_identities \
             (id, org_id, name, issuer_kind, issuer, audience, agent_id, conditions, agent_mode) \
             VALUES ($1, $2, $3, 'wag', $4, $5, $6, $7::jsonb, $8)",
        )
        .bind(policy)
        .bind(org)
        .bind(name)
        .bind(self.iss())
        .bind(ISSUER)
        .bind(agent)
        .bind(conditions.to_string())
        .bind(mode)
        .execute(&mut c)
        .await
        .unwrap();
        c.close().await.unwrap();
        policy
    }

    /// `(kind, outcome, attrs)` of the org's ledger, read as the superuser.
    async fn ledger(&self, org: Uuid) -> Vec<(String, String, String)> {
        let mut c = self.pg.admin().await;
        let rows = sql::query_as(
            "SELECT kind, outcome, attrs::text FROM audit_events WHERE org_id = $1 ORDER BY seq",
        )
        .bind(org)
        .fetch_all(&mut c)
        .await
        .unwrap();
        c.close().await.unwrap();
        rows
    }
}

#[tokio::test]
async fn wag_metadata_advertises_the_grant_and_profile() {
    let w = World::start().await;
    let r = call(
        &w.app,
        "GET",
        "/v1/oauth/.well-known/oauth-authorization-server",
        None,
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    let grants = r.body["grant_types_supported"].as_array().unwrap();
    assert!(grants.contains(&json!(GRANT)), "{grants:?}");
    assert_eq!(
        r.body["authorization_grant_profiles_supported"],
        json!(["urn:ietf:params:oauth:grant-profile:wag"])
    );
}

#[tokio::test]
async fn wag_grant_signs_the_platform_agent_in_once() {
    let w = World::start().await;
    let (org, _, agent) = w.workspace("acme").await;
    w.register(org, agent, "claude", json!([])).await;

    let grant = w.key.wag(&grant_claims(&w.iss(), "agent_1"));
    let r = present(&w.app, &grant).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(r.body["token_type"], "Bearer");
    assert_eq!(r.body["expires_in"], 900);
    assert!(r.body.get("refresh_token").is_none(), "{}", r.raw);
    let access = r.body["access_token"].as_str().unwrap();
    let jwks = call(&w.app, "GET", "/v1/oauth/jwks.json", None, None).await;
    let set: JwkSet = serde_json::from_value(jwks.body).unwrap();
    let claims = verify(access, &set.keys[0].verifying_key().unwrap()).unwrap();
    assert_eq!((claims.sub, claims.org), (agent, org));
    assert_eq!(claims.aud, AUDIENCE);

    // Single use.
    let again = present(&w.app, &grant).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert_eq!(again.body["error"], "invalid_grant");

    // A requested scope is answered with the one scope.
    let scoped = token(
        &w.app,
        &[
            ("grant_type", GRANT),
            ("assertion", &w.key.wag(&grant_claims(&w.iss(), "agent_1"))),
            ("resource", "https://gw.example/mcp/upstream/tickets"),
            ("scope", "tickets:read"),
        ],
    )
    .await;
    assert_eq!(scoped.status, StatusCode::OK, "{}", scoped.raw);
    assert_eq!(scoped.body["scope"], "agent");

    let ledger = w.ledger(org).await;
    let exchanged: Vec<_> = ledger
        .iter()
        .filter(|(k, _, _)| k == "workload_identity.exchanged")
        .collect();
    assert_eq!(exchanged.len(), 2, "{ledger:?}");
    assert!(
        exchanged[0].2.contains("agent_id=agent_1"),
        "{}",
        exchanged[0].2
    );
    assert!(
        ledger
            .iter()
            .any(|(k, o, a)| k == "workload_identity.denied"
                && o == "denied"
                && a.contains("replay"))
    );
    let text = format!("{ledger:?}");
    assert!(!text.contains("canary-nickname"));
    assert!(!text.contains(&grant));
}

#[tokio::test]
async fn wag_grant_rules_are_enforced() {
    let w = World::start().await;
    let (org, _, agent) = w.workspace("acme").await;
    w.register(org, agent, "claude", json!([])).await;
    let iss = w.iss();
    let refused = |r: &Reply, error: &str| {
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.raw);
        assert_eq!(r.body["error"], error, "{}", r.raw);
    };

    // typ must be oauth-wag+jwt.
    let plain = w.key.sign(Some("JWT"), &grant_claims(&iss, "agent_1"));
    refused(&present(&w.app, &plain).await, "invalid_grant");
    let none = w.key.sign(None, &grant_claims(&iss, "agent_1"));
    refused(&present(&w.app, &none).await, "invalid_grant");

    // aud names this authorization server only.
    let mut c = grant_claims(&iss, "agent_1");
    c["aud"] = json!([ISSUER, "https://other.example"]);
    refused(&present(&w.app, &w.key.wag(&c)).await, "invalid_grant");
    c["aud"] = json!("https://other.example");
    refused(&present(&w.app, &w.key.wag(&c)).await, "invalid_grant");

    // jti is required; lifetime is capped at 5 minutes.
    let mut c = grant_claims(&iss, "agent_1");
    c.as_object_mut().unwrap().remove("jti");
    refused(&present(&w.app, &w.key.wag(&c)).await, "invalid_grant");
    let mut c = grant_claims(&iss, "agent_1");
    c["exp"] = json!(now() + 600);
    refused(&present(&w.app, &w.key.wag(&c)).await, "invalid_grant");

    // Signed by another key.
    let other = TestKey::new("k1", 3);
    refused(
        &present(&w.app, &other.wag(&grant_claims(&iss, "agent_1"))).await,
        "invalid_grant",
    );

    // An issuer no workspace trusts.
    let stranger = stub_issuer(&w.key).await;
    refused(
        &present(
            &w.app,
            &w.key.wag(&grant_claims(&stranger.uri(), "agent_1")),
        )
        .await,
        "invalid_grant",
    );
    assert!(
        stranger.received_requests().await.unwrap().is_empty(),
        "an untrusted issuer is never fetched"
    );

    // resource: required, and only the gateway's MCP endpoint.
    let good = w.key.wag(&grant_claims(&iss, "agent_1"));
    let r = token(&w.app, &[("grant_type", GRANT), ("assertion", &good)]).await;
    refused(&r, "invalid_request");
    for resource in ["https://evil.example/mcp", "https://gw.example/v1/secrets"] {
        let r = token(
            &w.app,
            &[
                ("grant_type", GRANT),
                ("assertion", &good),
                ("resource", resource),
            ],
        )
        .await;
        refused(&r, "invalid_target");
    }
    // The grant refused for its resource was not spent.
    let r = present(&w.app, &good).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
}

#[tokio::test]
async fn wag_conditions_map_platform_agents() {
    let w = World::start().await;
    let (org, _, agent) = w.workspace("acme").await;
    let other = call(
        &w.app,
        "POST",
        "/v1/agents",
        Some(org),
        Some(json!({"name": "triage"})),
    )
    .await;
    assert_eq!(other.status, StatusCode::CREATED, "{}", other.raw);
    let triage =
        w.pg.internal_id(other.body["agent"]["id"].as_str().unwrap())
            .await;
    w.register(
        org,
        triage,
        "triage",
        json!([{"claim": "agent_id", "op": "eq", "value": "agent_T"}]),
    )
    .await;
    w.register(
        org,
        agent,
        "reports",
        json!([{"claim": "agent_id", "op": "eq", "value": "agent_R"}]),
    )
    .await;

    let jwks = call(&w.app, "GET", "/v1/oauth/jwks.json", None, None).await;
    let set: JwkSet = serde_json::from_value(jwks.body).unwrap();
    let key = set.keys[0].verifying_key().unwrap();
    let r = present(&w.app, &w.key.wag(&grant_claims(&w.iss(), "agent_T"))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(
        verify(r.body["access_token"].as_str().unwrap(), &key)
            .unwrap()
            .sub,
        triage
    );
    let r = present(&w.app, &w.key.wag(&grant_claims(&w.iss(), "agent_R"))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(
        verify(r.body["access_token"].as_str().unwrap(), &key)
            .unwrap()
            .sub,
        agent
    );

    // A platform agent no registration admits.
    let r = present(&w.app, &w.key.wag(&grant_claims(&w.iss(), "agent_X"))).await;
    assert_eq!(r.body["error"], "invalid_grant", "{}", r.raw);

    // Two registrations admitting the same agent: refused as ambiguous.
    w.register(org, agent, "everyone", json!([])).await;
    let r = present(&w.app, &w.key.wag(&grant_claims(&w.iss(), "agent_T"))).await;
    assert_eq!(r.body["error"], "invalid_grant", "{}", r.raw);
    assert!(r.raw.contains("more than one"), "{}", r.raw);
}

#[tokio::test]
async fn wag_two_workspaces_need_aud_tenant() {
    let w = World::start().await;
    let (a, a_public, a_agent) = w.workspace("acme").await;
    let (b, _, b_agent) = w.workspace("bravo").await;
    w.register(a, a_agent, "claude", json!([])).await;
    w.register(b, b_agent, "claude", json!([])).await;

    let r = present(&w.app, &w.key.wag(&grant_claims(&w.iss(), "agent_1"))).await;
    assert_eq!(r.body["error"], "invalid_grant", "{}", r.raw);
    assert!(r.raw.contains("aud_tenant"), "{}", r.raw);

    let mut c = grant_claims(&w.iss(), "agent_1");
    c["aud_tenant"] = json!(a_public);
    let r = present(&w.app, &w.key.wag(&c)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    let jwks = call(&w.app, "GET", "/v1/oauth/jwks.json", None, None).await;
    let set: JwkSet = serde_json::from_value(jwks.body).unwrap();
    let claims = verify(
        r.body["access_token"].as_str().unwrap(),
        &set.keys[0].verifying_key().unwrap(),
    )
    .unwrap();
    assert_eq!((claims.sub, claims.org), (a_agent, a));

    let mut c = grant_claims(&w.iss(), "agent_1");
    c["aud_tenant"] = json!("org_AAAAAAAAAAAAAA");
    let r = present(&w.app, &w.key.wag(&c)).await;
    assert_eq!(r.body["error"], "invalid_grant", "{}", r.raw);
}

#[tokio::test]
async fn wag_identity_from_the_api_and_not_at_workload_tokens() {
    let w = World::start().await;
    let (org, _, agent) = w.workspace("acme").await;
    let r = call(
        &w.app,
        "POST",
        "/v1/workload-identities",
        Some(org),
        Some(json!({
            "name": "Claude agents",
            "issuer_kind": "wag",
            "issuer": "https://127.0.0.1:9/issuers/iss_a",
            "agent_id": w.pg.public_id("agents", agent).await,
        })),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    let policy = w.pg.internal_id(r.body["id"].as_str().unwrap()).await;
    assert_eq!(r.body["issuer_kind"], "wag");
    assert_eq!(r.body["audience"], ISSUER);
    assert_eq!(r.body["conditions"], json!([]));
    assert_eq!(r.body["agent_mode"], "per_agent");

    // A wag registration is only usable as a grant at /v1/oauth/token.
    let grant = w.key.wag(&grant_claims(
        "https://127.0.0.1:9/issuers/iss_a",
        "agent_1",
    ));
    let r = call(
        &w.app,
        "POST",
        "/v1/workload-tokens",
        None,
        Some(json!({ "policy": encode_handle(org, policy), "token": grant })),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.raw);

    // The other kinds still need a subject pin.
    let r = call(
        &w.app,
        "POST",
        "/v1/workload-identities",
        Some(org),
        Some(json!({
            "name": "ci", "issuer_kind": "oidc", "issuer": "https://127.0.0.1:9",
            "audience": "x", "agent_id": w.pg.public_id("agents", agent).await,
        })),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.raw);
}

/// Slice W3: each platform agent gets a Locksmith agent of its own, created on its first grant
/// with a copy of the registration agent's access, and reused afterwards.
#[tokio::test]
async fn wag_per_agent_creates_one_agent_per_platform_agent() {
    let w = World::start().await;
    let (org, _, template) = w.workspace("acme").await;
    // The registration agent's access: one secret.
    let p = call(
        &w.app,
        "POST",
        "/v1/projects",
        Some(org),
        Some(json!({"name": "p"})),
    )
    .await;
    assert_eq!(p.status, StatusCode::CREATED, "{}", p.raw);
    let project = p.body["id"].as_str().unwrap().to_owned();
    let e = call(
        &w.app,
        "POST",
        &format!("/v1/projects/{project}/environments"),
        Some(org),
        Some(json!({"name": "dev"})),
    )
    .await;
    assert_eq!(e.status, StatusCode::CREATED, "{}", e.raw);
    let env = e.body["id"].as_str().unwrap().to_owned();
    let s = call(
        &w.app,
        "POST",
        &format!("/v1/projects/{project}/environments/{env}/secrets"),
        Some(org),
        Some(json!({"name": "TICKETS_KEY"})),
    )
    .await;
    assert_eq!(s.status, StatusCode::CREATED, "{}", s.raw);
    let secret = w.pg.internal_id(s.body["id"].as_str().unwrap()).await;
    let template_public = w.pg.public_id("agents", template).await;
    let g = call(
        &w.app,
        "POST",
        &format!("/v1/agents/{template_public}/grants"),
        Some(org),
        Some(json!({ "secret_id": s.body["id"] })),
    )
    .await;
    assert_eq!(g.status, StatusCode::CREATED, "{}", g.raw);
    w.register_as(org, template, "claude", json!([]), "per_agent")
        .await;

    let jwks = call(&w.app, "GET", "/v1/oauth/jwks.json", None, None).await;
    let set: JwkSet = serde_json::from_value(jwks.body).unwrap();
    let key = set.keys[0].verifying_key().unwrap();
    let sign_in = |agent: &'static str, nickname: &'static str| {
        let mut c = grant_claims(&w.iss(), agent);
        c["nickname"] = json!(nickname);
        w.key.wag(&c)
    };
    let agent_of = |r: &Reply| {
        assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
        verify(r.body["access_token"].as_str().unwrap(), &key)
            .unwrap()
            .sub
    };

    let triage = agent_of(&present(&w.app, &sign_in("agent_T", "Ticket triage")).await);
    let reports = agent_of(&present(&w.app, &sign_in("agent_R", "Reports")).await);
    let again = agent_of(&present(&w.app, &sign_in("agent_T", "Ticket triage")).await);
    assert_ne!(triage, template);
    assert_ne!(triage, reports);
    assert_eq!(triage, again, "the same platform agent keeps its agent");

    let mut c = w.pg.admin().await;
    let rows: Vec<(Uuid, String, Option<String>, Option<String>)> = sql::query_as(
        "SELECT a.id, a.name, p.platform_agent_id, p.nickname FROM platform_agents p \
         JOIN agents a ON a.id = p.agent_id WHERE p.org_id = $1 ORDER BY p.created_at",
    )
    .bind(org)
    .fetch_all(&mut c)
    .await
    .unwrap();
    assert_eq!(
        rows,
        [
            (
                triage,
                "Ticket triage".to_owned(),
                Some("agent_T".to_owned()),
                Some("Ticket triage".to_owned())
            ),
            (
                reports,
                "Reports".to_owned(),
                Some("agent_R".to_owned()),
                Some("Reports".to_owned())
            ),
        ]
    );
    // Each starts with a copy of the registration agent's access.
    let copied: Vec<(Uuid, Uuid)> = sql::query_as(
        "SELECT agent_id, secret_id FROM agent_grants WHERE org_id = $1 AND agent_id <> $2 \
         ORDER BY agent_id",
    )
    .bind(org)
    .bind(template)
    .fetch_all(&mut c)
    .await
    .unwrap();
    let mut want = vec![(triage, secret), (reports, secret)];
    want.sort();
    assert_eq!(copied, want);
    c.close().await.unwrap();

    let ledger = w.ledger(org).await;
    let created = ledger
        .iter()
        .filter(|(k, _, _)| k == "agent.created")
        .count();
    // The workspace's own agent plus the two platform agents.
    assert_eq!(created, 3, "{ledger:?}");
}
