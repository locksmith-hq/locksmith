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
use ls_control_plane::agent_token::{AUDIENCE, AgentClaims, AgentTokenSigner, JwkSet, verify};
use ls_control_plane::app::{self, AgentOAuth, AppState};
use ls_control_plane::auth::abuse::AbuseLimits;
use ls_control_plane::auth::external::{DEFAULT_MAX_LIFETIME, ExternalVerifier};
use ls_control_plane::auth::issuers::{IssuerAccess, IssuerRegistry};
use ls_control_plane::db::{PoolSettings, sql};
use ls_control_plane::readiness::ReadyFlag;
use ls_control_plane::workload::{CLAUDE_TAG_ISSUER, encode_handle};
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

fn state(db: ls_control_plane::db::Database, issuers: IssuerRegistry) -> AppState {
    AppState::new(true, Arc::new(ReadyFlag::new(true)), db)
        .with_workload_limits(AbuseLimits::default())
        .with_agent_signer(AgentTokenSigner::from_seed(Zeroizing::new([0x5a; 32])).unwrap())
        .with_agent_oauth(AgentOAuth::new("https://console.example", Some(ISSUER)))
        .with_workload_verifier(ExternalVerifier::new(issuers, DEFAULT_MAX_LIFETIME))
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
        let key = TestKey::new("k1", 9);
        let issuer = stub_issuer(&key).await;
        let app = Self::instance(&pg, &issuer);
        Self {
            pg,
            app,
            key,
            issuer,
        }
    }

    /// One instance of the API on this database. It reads Claude Tag's keys from the stub.
    fn instance(pg: &common::Pg, issuer: &MockServer) -> Router {
        let issuers = IssuerRegistry::new(DEV)
            .unwrap()
            .with_keys_at(CLAUDE_TAG_ISSUER, format!("{}/jwks", issuer.uri()));
        app::build(state(pg.app_db(PoolSettings::default()), issuers))
    }

    /// The verified claims of an access token.
    async fn access(&self, r: &Reply) -> AgentClaims {
        assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
        let jwks = call(&self.app, "GET", "/v1/oauth/jwks.json", None, None).await;
        let set: JwkSet = serde_json::from_value(jwks.body).unwrap();
        verify(
            r.body["access_token"].as_str().unwrap(),
            &set.keys[0].verifying_key().unwrap(),
        )
        .unwrap()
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
    /// superuser: the table stores https issuers only). It names no agent.
    async fn register(&self, org: Uuid, name: &str, conditions: Value) -> Uuid {
        self.register_issuer(org, name, &self.iss(), conditions)
            .await
    }

    async fn register_issuer(
        &self,
        org: Uuid,
        name: &str,
        issuer: &str,
        conditions: Value,
    ) -> Uuid {
        let policy = Uuid::now_v7();
        let mut c = self.pg.admin().await;
        sql::query("ALTER TABLE workload_identities DROP CONSTRAINT IF EXISTS workload_identities_issuer_check")
            .execute(&mut c)
            .await
            .unwrap();
        sql::query(
            "INSERT INTO workload_identities \
             (id, org_id, name, issuer_kind, issuer, audience, agent_id, conditions) \
             VALUES ($1, $2, $3, 'wag', $4, $5, NULL, $6::jsonb)",
        )
        .bind(policy)
        .bind(org)
        .bind(name)
        .bind(issuer)
        .bind(ISSUER)
        .bind(conditions.to_string())
        .execute(&mut c)
        .await
        .unwrap();
        c.close().await.unwrap();
        policy
    }

    /// The platform agent id (`agent_id` claim) behind the workspace agent `agent`.
    async fn platform_agent_of(&self, agent: Uuid) -> Option<String> {
        let mut c = self.pg.admin().await;
        let found: Option<Option<String>> =
            sql::query_scalar("SELECT platform_agent_id FROM platform_agents WHERE agent_id = $1")
                .bind(agent)
                .fetch_optional(&mut c)
                .await
                .unwrap();
        c.close().await.unwrap();
        found.flatten()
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
    let (org, _, _) = w.workspace("acme").await;
    w.register(org, "claude", json!([])).await;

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
    assert_eq!(claims.org, org);
    assert_eq!(claims.aud, AUDIENCE);
    // The platform agent is an agent of its own.
    assert_eq!(
        w.platform_agent_of(claims.sub).await.as_deref(),
        Some("agent_1")
    );

    // Agent data model v2, slice V2c: the platform agent has one live `platform` credential, by its subject.
    let mut c = w.pg.admin().await;
    let (kind, subject): (String, String) = sql::query_as(
        "SELECT kind, subject FROM agent_credentials WHERE agent_id = $1 AND revoked_at IS NULL",
    )
    .bind(claims.sub)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(kind, "platform");
    assert!(!subject.is_empty());
    drop(c);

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

    // A revoked platform credential signs the platform agent in no more.
    let mut c = w.pg.admin().await;
    sql::query("UPDATE agent_credentials SET revoked_at = now() WHERE agent_id = $1")
        .bind(claims.sub)
        .execute(&mut c)
        .await
        .unwrap();
    drop(c);
    let r = present(&w.app, &w.key.wag(&grant_claims(&w.iss(), "agent_1"))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.raw);
    assert_eq!(r.body["error"], "invalid_grant");
}

#[tokio::test]
async fn wag_grant_follows_workspace_holds() {
    let w = World::start().await;
    let (org, _, _) = w.workspace("held").await;
    w.register(org, "claude", json!([])).await;
    let hold = async |stops: &[&str]| {
        let mut c = w.pg.admin().await;
        sql::query("UPDATE workspace_holds SET lifted_at = now(), lifted_by = 'service:control_plane' WHERE org_id = $1 AND lifted_at IS NULL")
            .bind(org)
            .execute(&mut c)
            .await
            .unwrap();
        if stops.is_empty() {
            return;
        }
        sql::query(
            "INSERT INTO workspace_holds (org_id, key, stops, reason, placed_by) \
             VALUES ($1, 'billing.suspension', $2, 'held', 'service:control_plane')",
        )
        .bind(org)
        .bind(stops.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
        .execute(&mut c)
        .await
        .unwrap();
    };
    // `changes` stops a grant that would create a new agent.
    hold(&["changes"]).await;
    let r = present(&w.app, &w.key.wag(&grant_claims(&w.iss(), "agent_1"))).await;
    assert_eq!(r.status, StatusCode::LOCKED, "{}", r.raw);
    // Without it the agent is made; an agent that exists signs in under `changes` alone.
    hold(&[]).await;
    let r = present(&w.app, &w.key.wag(&grant_claims(&w.iss(), "agent_2"))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    hold(&["changes"]).await;
    let r = present(&w.app, &w.key.wag(&grant_claims(&w.iss(), "agent_2"))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    // `agents` stops every grant.
    hold(&["agents"]).await;
    let r = present(&w.app, &w.key.wag(&grant_claims(&w.iss(), "agent_2"))).await;
    assert_eq!(r.status, StatusCode::LOCKED, "{}", r.raw);
}

#[tokio::test]
async fn wag_grant_rules_are_enforced() {
    let w = World::start().await;
    let (org, _, _) = w.workspace("acme").await;
    w.register(org, "claude", json!([])).await;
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

    // resource: only the gateway's MCP endpoint.
    let good = w.key.wag(&grant_claims(&iss, "agent_1"));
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
    // The grant refused for its resource was not spent. Its token is for the server asked for.
    let r = present(&w.app, &good).await;
    assert_eq!(w.access(&r).await.resource.as_deref(), Some("/mcp"));
    let one = w.key.wag(&grant_claims(&iss, "agent_1"));
    let r = token(
        &w.app,
        &[
            ("grant_type", GRANT),
            ("assertion", &one),
            ("resource", "https://gw.example/mcp/upstream/tickets/"),
        ],
    )
    .await;
    assert_eq!(
        w.access(&r).await.resource.as_deref(),
        Some("/mcp/upstream/tickets")
    );
    // Without a resource it is for the whole gateway.
    let any = w.key.wag(&grant_claims(&iss, "agent_1"));
    let r = token(&w.app, &[("grant_type", GRANT), ("assertion", &any)]).await;
    assert_eq!(w.access(&r).await.resource, None);
}

#[tokio::test]
async fn wag_conditions_narrow_which_platform_agents_sign_in() {
    let w = World::start().await;
    let (org, _, _) = w.workspace("acme").await;
    w.register(
        org,
        "triage",
        json!([{"claim": "agent_id", "op": "eq", "value": "agent_T"}]),
    )
    .await;
    w.register(
        org,
        "reports",
        json!([{"claim": "agent_id", "op": "eq", "value": "agent_R"}]),
    )
    .await;

    let jwks = call(&w.app, "GET", "/v1/oauth/jwks.json", None, None).await;
    let set: JwkSet = serde_json::from_value(jwks.body).unwrap();
    let key = set.keys[0].verifying_key().unwrap();
    let agent_of = |r: &Reply| {
        assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
        verify(r.body["access_token"].as_str().unwrap(), &key)
            .unwrap()
            .sub
    };
    let t = agent_of(&present(&w.app, &w.key.wag(&grant_claims(&w.iss(), "agent_T"))).await);
    let r = agent_of(&present(&w.app, &w.key.wag(&grant_claims(&w.iss(), "agent_R"))).await);
    assert_ne!(t, r);
    assert_eq!(w.platform_agent_of(t).await.as_deref(), Some("agent_T"));
    assert_eq!(w.platform_agent_of(r).await.as_deref(), Some("agent_R"));

    // A platform agent no registration admits.
    let x = present(&w.app, &w.key.wag(&grant_claims(&w.iss(), "agent_X"))).await;
    assert_eq!(x.body["error"], "invalid_grant", "{}", x.raw);

    // Two registrations admitting the same agent: refused as ambiguous.
    w.register(org, "everyone", json!([])).await;
    let r = present(&w.app, &w.key.wag(&grant_claims(&w.iss(), "agent_T"))).await;
    assert_eq!(r.body["error"], "invalid_grant", "{}", r.raw);
    assert!(r.raw.contains("more than one"), "{}", r.raw);
}

#[tokio::test]
async fn wag_two_workspaces_need_aud_tenant() {
    let w = World::start().await;
    let (a, a_public, _) = w.workspace("acme").await;
    let (b, _, _) = w.workspace("bravo").await;
    w.register(a, "claude", json!([])).await;
    w.register(b, "claude", json!([])).await;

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
    assert_eq!(claims.org, a);

    let mut c = grant_claims(&w.iss(), "agent_1");
    c["aud_tenant"] = json!("org_AAAAAAAAAAAAAA");
    let r = present(&w.app, &w.key.wag(&c)).await;
    assert_eq!(r.body["error"], "invalid_grant", "{}", r.raw);
}

/// A grant spent on one instance of the API is spent on every other.
#[tokio::test]
async fn wag_grant_is_single_use_on_every_instance() {
    let w = World::start().await;
    let (org, _, _) = w.workspace("acme").await;
    w.register(org, "claude", json!([])).await;
    let other = World::instance(&w.pg, &w.issuer);

    let grant = w.key.wag(&grant_claims(&w.iss(), "agent_1"));
    let (a, b) = tokio::join!(present(&w.app, &grant), present(&other, &grant));
    let ok = [&a, &b]
        .iter()
        .filter(|r| r.status == StatusCode::OK)
        .count();
    assert_eq!(ok, 1, "{} {}", a.raw, b.raw);
    let again = present(&other, &grant).await;
    assert_eq!(again.body["error"], "invalid_grant", "{}", again.raw);
    assert!(again.raw.contains("already used"), "{}", again.raw);
}

/// What Claude Tag signs for one agent of the organization `org`, for the workspace issuer `aud`.
fn claude_tag_claims(org: &str, aud: &str) -> Value {
    let t = now();
    json!({
        "iss": CLAUDE_TAG_ISSUER,
        "sub": format!("wimse://identity.anthropic.com/org/{org}/agent/cagt_1"),
        "aud": [aud],
        "iat": t, "nbf": t - 15, "exp": t + 600,
        "jti": Uuid::new_v4().to_string(),
        "tenant": org, "agent_id": "cagt_1", "profile_id": "capp_1", "platform": "slack",
        "slack_workspace_id": "T1", "slack_channel_id": "C1",
    })
}

/// Every Claude Tag customer has the same issuer, so only the customer a workspace named gets in, and only to the
/// workspace its admin entered.
#[tokio::test]
async fn wag_claude_tag_signs_in_only_the_customer_the_workspace_named() {
    let w = World::start().await;
    let (org, public, _) = w.workspace("acme").await;
    let (other, other_public, _) = w.workspace("bravo").await;
    let tenant = |id: &str| json!([{"claim": "tenant", "op": "eq", "value": id}]);
    w.register_issuer(org, "Claude Tag", CLAUDE_TAG_ISSUER, tenant("org_acme"))
        .await;
    let ours = format!("{ISSUER}/{public}");
    let refused = |r: &Reply, why: &str| {
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.raw);
        assert_eq!(r.body["error"], "invalid_grant", "{}", r.raw);
        assert!(r.raw.contains(why), "{why}: {}", r.raw);
    };

    // An agent of another Claude customer, whatever audience it was given.
    let stranger = w.key.wag(&claude_tag_claims("org_evil", &ours));
    refused(&present(&w.app, &stranger).await, "admits this agent");
    // The issuer without a workspace says nothing about whose workspace is meant.
    let nobodys = w.key.wag(&claude_tag_claims("org_acme", ISSUER));
    refused(&present(&w.app, &nobodys).await, "issuer URL");
    // A workspace that does not trust it, and one that does not exist.
    for id in [other_public.as_str(), "org_AAAAAAAAAAAAAA"] {
        let lost = w
            .key
            .wag(&claude_tag_claims("org_acme", &format!("{ISSUER}/{id}")));
        refused(&present(&w.app, &lost).await, "not trusted");
    }
    // An `aud_tenant` that disagrees with the audience.
    let mut both = claude_tag_claims("org_acme", &ours);
    both["aud_tenant"] = json!(other_public);
    refused(&present(&w.app, &w.key.wag(&both)).await, "aud_tenant");

    // Its own agent signs in, with either `typ` and a 10-minute grant.
    let r = present(&w.app, &w.key.wag(&claude_tag_claims("org_acme", &ours))).await;
    let first = w.access(&r).await;
    assert_eq!(first.org, org);
    let plain = w
        .key
        .sign(Some("JWT"), &claude_tag_claims("org_acme", &ours));
    let again = w.access(&present(&w.app, &plain).await).await;
    assert_eq!(again.sub, first.sub, "the same platform agent");

    // Another workspace that names the same customer takes nothing: the audience says which one is meant.
    w.register_issuer(other, "Claude Tag", CLAUDE_TAG_ISSUER, tenant("org_acme"))
        .await;
    let r = present(&w.app, &w.key.wag(&claude_tag_claims("org_acme", &ours))).await;
    assert_eq!(w.access(&r).await.org, org);

    // A registration with no such condition, stored before the rule, lets nobody in.
    let (old, old_public, _) = w.workspace("old").await;
    w.register_issuer(old, "Claude Tag", CLAUDE_TAG_ISSUER, json!([]))
        .await;
    let grant = w.key.wag(&claude_tag_claims(
        "org_acme",
        &format!("{ISSUER}/{old_public}"),
    ));
    refused(&present(&w.app, &grant).await, "admits this agent");
}

#[tokio::test]
async fn wag_shared_issuer_is_trusted_only_with_the_customer_named() {
    let w = World::start().await;
    let (org, public, _) = w.workspace("acme").await;
    let create = async |name: &str, conditions: Value| {
        call(
            &w.app,
            "POST",
            "/v1/workload-identities",
            Some(org),
            Some(json!({
                "name": name, "issuer_kind": "wag", "issuer": CLAUDE_TAG_ISSUER,
                "conditions": conditions,
            })),
        )
        .await
    };
    for conditions in [
        json!([]),
        json!([{"claim": "agent_id", "pattern": "cagt_1"}]),
        json!([{"claim": "tenant", "pattern": "org_*"}]),
    ] {
        let r = create("Claude Tag", conditions).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.raw);
        assert!(r.raw.contains("your organization"), "{}", r.raw);
    }
    let r = create(
        "Claude Tag",
        json!([{"claim": "tenant", "pattern": "org_acme"}]),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    // The issuer URL its admin enters at the platform.
    assert_eq!(r.body["audience"], format!("{ISSUER}/{public}"));

    // A platform added before its issuer needed one shows it too.
    let conditions = json!([{"claim": "tenant", "op": "eq", "value": "org_acme"}]);
    w.register_issuer(org, "Older", CLAUDE_TAG_ISSUER, conditions)
        .await;
    let r = call(&w.app, "GET", "/v1/workload-identities", Some(org), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    let listed = r.body["items"].as_array().unwrap();
    assert_eq!(listed.len(), 2, "{}", r.raw);
    for platform in listed {
        assert_eq!(platform["audience"], format!("{ISSUER}/{public}"));
    }
}

/// A new project and environment of `org`: their public ids.
async fn project(w: &World, org: Uuid, name: &str) -> (String, String) {
    let p = call(
        &w.app,
        "POST",
        "/v1/projects",
        Some(org),
        Some(json!({ "name": name })),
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
    (project, e.body["id"].as_str().unwrap().to_owned())
}

#[tokio::test]
async fn wag_identity_from_the_api_and_not_at_workload_tokens() {
    let w = World::start().await;
    let (org, _, agent) = w.workspace("acme").await;
    let (project, env) = project(&w, org, "shop").await;
    let r = call(
        &w.app,
        "POST",
        "/v1/workload-identities",
        Some(org),
        Some(json!({
            "name": "Claude agents",
            "issuer_kind": "wag",
            "issuer": "https://127.0.0.1:9/issuers/iss_a",
            "access": [{"project_id": project}, {"project_id": project, "environment_id": env}],
        })),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    let policy = w.pg.internal_id(r.body["id"].as_str().unwrap()).await;
    assert_eq!(r.body["issuer_kind"], "wag");
    assert_eq!(r.body["audience"], ISSUER);
    assert_eq!(r.body["agent_id"], Value::Null);
    assert_eq!(r.body["conditions"], json!([]));
    assert_eq!(
        r.body["access"],
        json!([
            {"project_id": project, "environment_id": null},
            {"project_id": project, "environment_id": env}
        ])
    );

    // A platform names no agent.
    let r = call(
        &w.app,
        "POST",
        "/v1/workload-identities",
        Some(org),
        Some(json!({
            "name": "with agent", "issuer_kind": "wag",
            "issuer": "https://127.0.0.1:9/issuers/iss_b",
            "agent_id": w.pg.public_id("agents", agent).await,
        })),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.raw);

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

    // The other kinds still need a subject pin, and an agent.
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

/// Slice W3: every platform agent is an agent of its own, created on its first grant with the
/// platform's starting access, and reused afterwards.
#[tokio::test]
async fn wag_each_platform_agent_is_an_agent_with_the_platform_access() {
    let w = World::start().await;
    let (org, _, _) = w.workspace("acme").await;
    let (project, _) = project(&w, org, "shop").await;
    let project_id = w.pg.internal_id(&project).await;
    let policy = w.register(org, "claude", json!([])).await;
    let mut c = w.pg.admin().await;
    sql::query(
        "INSERT INTO platform_access (org_id, workload_identity_id, project_id) VALUES ($1, $2, $3)",
    )
    .bind(org)
    .bind(policy)
    .bind(project_id)
    .execute(&mut c)
    .await
    .unwrap();

    let jwks = call(&w.app, "GET", "/v1/oauth/jwks.json", None, None).await;
    let set: JwkSet = serde_json::from_value(jwks.body).unwrap();
    let key = set.keys[0].verifying_key().unwrap();
    let sign_in = |agent: &'static str, nickname: &'static str| {
        let mut claims = grant_claims(&w.iss(), agent);
        claims["nickname"] = json!(nickname);
        w.key.wag(&claims)
    };
    let agent_of = |r: &Reply| {
        assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
        verify(r.body["access_token"].as_str().unwrap(), &key)
            .unwrap()
            .sub
    };

    let triage = agent_of(&present(&w.app, &sign_in("agent_T", "Ticket triage")).await);
    let reports = agent_of(&present(&w.app, &sign_in("agent_R", "Rep\u{200b}orts\u{202e}")).await);
    let again = agent_of(&present(&w.app, &sign_in("agent_T", "Ticket triage")).await);
    assert_ne!(triage, reports);
    assert_eq!(triage, again, "the same platform agent keeps its agent");

    let rows: Vec<(Uuid, String, Option<String>, Option<String>)> = sql::query_as(
        "SELECT a.id, a.name, p.platform_agent_id, p.nickname FROM platform_agents p \
         JOIN agents a ON a.id = p.agent_id WHERE p.org_id = $1 ORDER BY p.created_at",
    )
    .bind(org)
    .fetch_all(&mut c)
    .await
    .unwrap();
    let s = |v: &str| Some(v.to_owned());
    assert_eq!(
        rows,
        [
            (
                triage,
                "Ticket triage".to_owned(),
                s("agent_T"),
                s("Ticket triage")
            ),
            (reports, "Reports".to_owned(), s("agent_R"), s("Reports")),
        ]
    );
    // Each starts with the platform's access: a project grant.
    let mut granted: Vec<(Uuid, Uuid, Option<Uuid>)> = sql::query_as(
        "SELECT agent_id, project_id, environment_id FROM agent_grants WHERE org_id = $1 AND secret_id IS NULL",
    )
    .bind(org)
    .fetch_all(&mut c)
    .await
    .unwrap();
    granted.sort();
    let mut want = vec![(triage, project_id, None), (reports, project_id, None)];
    want.sort();
    assert_eq!(granted, want);
    c.close().await.unwrap();

    let ledger = w.ledger(org).await;
    let created = ledger
        .iter()
        .filter(|(k, _, _)| k == "agent.created")
        .count();
    // The workspace's own agent plus the two platform agents.
    assert_eq!(created, 3, "{ledger:?}");
}
