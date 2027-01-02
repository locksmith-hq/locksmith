//! D4 task 3.3: `POST /v1/workload-tokens` against a wiremock stub issuer and a throwaway
//! `postgres:18` container (testcontainers; needs Docker). The minted token verifies with the
//! gateway verifier and carries only the agent claims; policy delete and grant revoke cut access;
//! every failure body is identical; the external token appears in no log line or ledger row.

mod common;

use common::http::{Reply, call, send};
use common::jwt::{TestKey, now, payload, signer, stub_issuer};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use ls_control_plane::agent_token::{AUDIENCE, JwkSet, verify};
use ls_control_plane::app::{self, AppState};
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::auth::abuse::AbuseLimits;
use ls_control_plane::auth::external::{DEFAULT_MAX_LIFETIME, ExternalVerifier};
use ls_control_plane::auth::issuers::{IssuerAccess, IssuerRegistry};
use ls_control_plane::db::{PoolSettings, sql};
use ls_control_plane::readiness::ReadyFlag;
use ls_control_plane::workload::encode_handle;
use p256::pkcs8::EncodePrivateKey as _;
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx_core::connection::Connection;
use uuid::Uuid;
use wiremock::MockServer;

#[path = "workload_exchange/abuse.rs"]
mod abuse;

// Test-only values.
const SERVICE_TOKEN: &str = "test-only-gateway-service-token-0123456789";
const AUD: &str = "https://locksmith.example";
const DEV: IssuerAccess = IssuerAccess {
    allow_private_hosts: true,
};

/// GitHub-shaped claims for `issuer`. `canary` rides in `actor`, a claim no policy names.
fn claims(issuer: &str, git_ref: &str) -> Value {
    let t = now();
    json!({
        "iss": issuer, "aud": AUD, "sub": format!("repo:acme/api:ref:{git_ref}"),
        "repository": "acme/api", "ref": git_ref, "actor": "canary-actor-name",
        "jti": format!("jti-{}", Uuid::new_v4()), "iat": t, "nbf": t, "exp": t + 600,
    })
}

async fn exchange(app: &Router, policy: &str, token: &str) -> Reply {
    call(
        app,
        "POST",
        "/v1/workload-tokens",
        None,
        Some(json!({ "policy": policy, "token": token })),
    )
    .await
}

fn state(
    db: ls_control_plane::db::Database,
    access: IssuerAccess,
    limits: AbuseLimits,
) -> AppState {
    AppState::new(true, Arc::new(ReadyFlag::new(true)), db)
        .with_workload_limits(limits)
        .with_service_token(ServiceToken::new(SecretString::from(SERVICE_TOKEN)))
        .with_agent_signer(signer())
        .with_workload_verifier(ExternalVerifier::new(
            IssuerRegistry::new(access).unwrap(),
            DEFAULT_MAX_LIFETIME,
        ))
}

struct Fixture {
    pg: common::Pg,
    app: Router,
    org: Uuid,
    agent: Uuid,
    grant: Uuid,
    key: TestKey,
    issuer: MockServer,
    policy: Uuid,
}

impl Fixture {
    async fn start() -> Self {
        Self::start_with(AbuseLimits::default()).await
    }

    async fn start_with(limits: AbuseLimits) -> Self {
        let pg = common::Pg::migrated().await;
        let app = app::build(state(pg.app_db(PoolSettings::default()), DEV, limits));
        let org = org_id(
            &pg,
            call(&app, "POST", "/v1/orgs", None, Some(json!({"name": "a"}))).await,
        )
        .await;
        let p = id(call(
            &app,
            "POST",
            "/v1/projects",
            Some(org),
            Some(json!({"name": "p"})),
        )
        .await);
        let e = id(call(
            &app,
            "POST",
            &format!("/v1/projects/{p}/environments"),
            Some(org),
            Some(json!({"name": "dev"})),
        )
        .await);
        let secret = id(call(
            &app,
            "POST",
            &format!("/v1/projects/{p}/environments/{e}/secrets"),
            Some(org),
            Some(json!({"name": "UPSTREAM_KEY"})),
        )
        .await);
        let r = call(
            &app,
            "POST",
            "/v1/agents",
            Some(org),
            Some(json!({"name": "ci"})),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
        let agent: Uuid = r.body["agent"]["id"].as_str().unwrap().parse().unwrap();
        let g = call(
            &app,
            "POST",
            &format!("/v1/agents/{agent}/grants"),
            Some(org),
            Some(json!({ "secret_id": secret })),
        )
        .await;
        assert_eq!(g.status, StatusCode::CREATED, "{}", g.raw);
        let key = TestKey::new("k1", 7);
        let issuer = stub_issuer(&key).await;
        let policy = insert_policy(&pg, org, agent, &issuer.uri(), "ci").await;
        Self {
            pg,
            app,
            org,
            agent,
            grant: g.body["id"].as_str().unwrap().parse().unwrap(),
            key,
            issuer,
            policy,
        }
    }

    fn handle(&self) -> String {
        encode_handle(self.org, self.policy)
    }

    fn token(&self, git_ref: &str) -> String {
        self.key.mint(&claims(&self.issuer.uri(), git_ref))
    }

    /// The agent's grants as the gateway would look them up.
    async fn grants(&self) -> Value {
        let req = Request::builder()
            .uri(format!("/internal/v1/agents/{}/grants", self.agent))
            .header("x-locksmith-org", self.org.to_string())
            .header("authorization", format!("Bearer {SERVICE_TOKEN}"))
            .body(Body::empty())
            .unwrap();
        send(&self.app, req).await.body["items"].clone()
    }

    /// `(kind, outcome, actor, attrs)` of the org's ledger, read as the superuser.
    async fn ledger(&self) -> Vec<(String, String, String, String)> {
        let mut c = self.pg.admin().await;
        let rows = sql::query_as(
            "SELECT kind, outcome, actor, attrs::text FROM audit_events \
             WHERE org_id = $1 ORDER BY seq",
        )
        .bind(self.org)
        .fetch_all(&mut c)
        .await
        .unwrap();
        c.close().await.unwrap();
        rows
    }
}

/// The internal id of the org a `POST /v1/orgs` reply created.
async fn org_id(pg: &common::Pg, r: Reply) -> Uuid {
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    pg.internal_id(r.body["id"].as_str().unwrap()).await
}

fn id(r: Reply) -> Uuid {
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    r.body["id"].as_str().unwrap().parse().unwrap()
}

/// A policy on the (plain http, loopback) stub issuer, written as the superuser: the create API
/// requires an https issuer.
async fn insert_policy(pg: &common::Pg, org: Uuid, agent: Uuid, issuer: &str, name: &str) -> Uuid {
    insert_policy_ref(pg, org, agent, issuer, name, "refs/heads/main").await
}

/// [`insert_policy`] pinned to `git_ref`.
async fn insert_policy_ref(
    pg: &common::Pg,
    org: Uuid,
    agent: Uuid,
    issuer: &str,
    name: &str,
    git_ref: &str,
) -> Uuid {
    let policy = Uuid::now_v7();
    let mut c = pg.admin().await;
    // The table only stores https issuers; the stub is plain http on loopback (test only).
    sql::query("ALTER TABLE workload_identities DROP CONSTRAINT IF EXISTS workload_identities_issuer_check")
        .execute(&mut c)
        .await
        .unwrap();
    sql::query(
        "INSERT INTO workload_identities \
         (id, org_id, name, issuer_kind, issuer, audience, agent_id, conditions) \
         VALUES ($1, $2, $3, 'github', $4, $5, $6, $7::jsonb)",
    )
    .bind(policy)
    .bind(org)
    .bind(name)
    .bind(issuer)
    .bind(AUD)
    .bind(agent)
    .bind(
        json!([
            {"claim": "repository", "op": "eq", "value": "acme/api"},
            {"claim": "ref", "op": "eq", "value": git_ref},
        ])
        .to_string(),
    )
    .execute(&mut c)
    .await
    .unwrap();
    c.close().await.unwrap();
    policy
}

fn keys(v: &Value) -> Vec<&str> {
    let mut k: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    k.sort_unstable();
    k
}

#[tokio::test]
async fn workload_exchange_mints_a_gateway_verifiable_agent_token() {
    let capture = common::capture_logs();

    let f = Fixture::start().await;
    let external = f.token("refs/heads/main");
    let r = exchange(&f.app, &f.handle(), &external).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_eq!(
        keys(&r.body),
        ["access_token", "expires_at", "expires_in", "token_type"]
    );
    assert_eq!(r.body["expires_in"], 900);
    let token = r.body["access_token"].as_str().unwrap();

    // Verifies with the gateway's verifier and the served JWKS; only the agent claims.
    let jwks = call(&f.app, "GET", "/.well-known/jwks.json", None, None).await;
    let set: JwkSet = serde_json::from_value(jwks.body).unwrap();
    let claims = verify(token, &set.keys[0].verifying_key().unwrap()).unwrap();
    assert_eq!((claims.sub, claims.org), (f.agent, f.org));
    assert_eq!(claims.aud, AUDIENCE);
    assert_eq!(claims.exp - claims.iat, 15 * 60);
    assert_eq!(
        keys(&payload(token)),
        ["aud", "exp", "iat", "jti", "org", "sub"]
    );
    assert!(!r.raw.contains("canary-actor-name"));

    // The agent's grants (not the token) decide what it can do: unchanged.
    assert_eq!(f.grants().await.as_array().unwrap().len(), 1);

    // last_used_at is set, and only once within the throttle window.
    let got = call(
        &f.app,
        "GET",
        &format!("/v1/workload-identities/{}", f.policy),
        Some(f.org),
        None,
    )
    .await;
    let first = got.body["last_used_at"].as_str().unwrap().to_owned();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(
        exchange(&f.app, &f.handle(), &f.token("refs/heads/main"))
            .await
            .status,
        StatusCode::OK
    );
    let got = call(
        &f.app,
        "GET",
        &format!("/v1/workload-identities/{}", f.policy),
        Some(f.org),
        None,
    )
    .await;
    assert_eq!(got.body["last_used_at"], first.as_str());

    // Ledger: two `exchanged` events with ids and the issuer host only.
    let events: Vec<_> = f
        .ledger()
        .await
        .into_iter()
        .filter(|e| e.0 == "workload_identity.exchanged")
        .collect();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].1, "ok");
    assert_eq!(events[0].2, format!("agent:{}", f.agent));
    assert!(events[0].3.contains(&f.agent.to_string()));
    // The claims the policy names are on the event; the unnamed `actor` claim is not.
    for e in &events {
        let attrs: Value = serde_json::from_str(&e.3).unwrap();
        assert_eq!(
            attrs["claims"],
            json!({"text": "repository=acme/api ref=refs/heads/main"}),
            "{attrs}"
        );
    }

    // The external token is in no log line and no stored row; the claims logged are the ones
    // the policy names.
    let logs = capture.contents();
    let all_logs = capture.all_contents();
    let ledger_and_rows = f.pg.dump_text().await;
    for haystack in [&all_logs, &ledger_and_rows] {
        assert!(!haystack.contains(&external), "external token leaked");
        assert!(!haystack.contains(external.split('.').nth(2).unwrap()));
        assert!(!haystack.contains("canary-actor-name"));
    }
    assert!(logs.contains("exchange_workload_token"));
    assert!(logs.contains("repository=acme/api ref=refs/heads/main"));
}

#[tokio::test]
async fn workload_exchange_every_failure_is_the_same_401() {
    let capture = common::capture_logs();

    let f = Fixture::start().await;
    let url = f.issuer.uri();
    let good_handle = f.handle();
    let other_key = TestKey::new("k1", 9);

    // A policy whose issuer is unreachable (nothing listens on port 9).
    let down = insert_policy(&f.pg, f.org, f.agent, "http://127.0.0.1:9", "down").await;
    // The policy handle of another org.
    let other_org = org_id(
        &f.pg,
        call(&f.app, "POST", "/v1/orgs", None, Some(json!({"name": "b"}))).await,
    )
    .await;

    let mut wrong_aud = claims(&url, "refs/heads/main");
    wrong_aud["aud"] = json!("https://other.example");
    let mut expired = claims(&url, "refs/heads/main");
    let t = now() - 3000;
    expired["iat"] = json!(t);
    expired["nbf"] = json!(t);
    expired["exp"] = json!(t + 600);
    let wrong_iss = claims("https://attacker.example", "refs/heads/main");

    let cases: Vec<(&str, String, String)> = vec![
        (
            "wrong ref",
            good_handle.clone(),
            f.token("refs/heads/feature"),
        ),
        ("wrong aud", good_handle.clone(), f.key.mint(&wrong_aud)),
        ("expired", good_handle.clone(), f.key.mint(&expired)),
        ("wrong iss", good_handle.clone(), f.key.mint(&wrong_iss)),
        (
            "forged signature",
            good_handle.clone(),
            other_key.mint(&claims(&url, "refs/heads/main")),
        ),
        ("garbage token", good_handle.clone(), "not-a-jwt".into()),
        ("empty token", good_handle.clone(), String::new()),
        (
            "issuer down",
            encode_handle(f.org, down),
            f.key.mint(&claims("http://127.0.0.1:9", "refs/heads/main")),
        ),
        (
            "unknown policy",
            encode_handle(f.org, Uuid::now_v7()),
            f.token("refs/heads/main"),
        ),
        (
            "policy of another org",
            encode_handle(other_org, f.policy),
            f.token("refs/heads/main"),
        ),
        (
            "malformed handle",
            "lsw_nope".into(),
            f.token("refs/heads/main"),
        ),
        ("no handle", String::new(), f.token("refs/heads/main")),
    ];
    let mut first: Option<(String, Value)> = None;
    for (name, handle, token) in &cases {
        let r = exchange(&f.app, handle, token).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{name}: {}", r.raw);
        assert_eq!(
            r.body["type"], "urn:locksmith:problem:unauthenticated",
            "{name}"
        );
        let shape = (r.raw.clone(), r.body.clone());
        match &first {
            None => first = Some(shape),
            Some(f0) => assert_eq!(f0, &shape, "{name}: body differs"),
        }
        if token.len() > 20 {
            assert!(!r.raw.contains(token.as_str()));
        }
    }

    // Policy-known refusals are on the ledger with a static reason; unknown handles are not.
    let denied: Vec<_> = f
        .ledger()
        .await
        .into_iter()
        .filter(|e| e.0 == "workload_identity.denied")
        .collect();
    assert_eq!(denied.len(), 8, "{denied:?}");
    for e in &denied {
        assert_eq!(e.1, "denied");
        assert_eq!(e.2, "service:control_plane");
        assert!(e.3.contains("reason"));
    }
    assert!(denied.iter().any(|e| e.3.contains("claims")));
    // Only a refusal after the token verified carries claim values (`claims` and `replay`);
    // refusals before verification record none.
    for e in &denied {
        let attrs: Value = serde_json::from_str(&e.3).unwrap();
        let after_verify = matches!(attrs["reason"]["code"].as_str(), Some("claims" | "replay"));
        assert_eq!(attrs.get("claims").is_some(), after_verify, "{attrs}");
    }

    // No external token text anywhere.
    let logs = capture.contents();
    let all_logs = capture.all_contents();
    let rows = f.pg.dump_text().await;
    for (_, _, token) in &cases {
        if token.len() > 20 {
            assert!(!all_logs.contains(token.as_str()) && !rows.contains(token.as_str()));
        }
    }
    assert!(!all_logs.contains("canary-actor-name") && !rows.contains("canary-actor-name"));
    assert!(logs.contains("reason=\"claims\"") || logs.contains("reason=claims"));

    // Malformed bodies are rejected before any credential check, without echoing the token.
    let r = call(
        &f.app,
        "POST",
        "/v1/workload-tokens",
        None,
        Some(json!({ "policy": good_handle, "token": "canary-extra", "x": 1 })),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(!r.raw.contains("canary-extra"));
}

#[tokio::test]
async fn workload_exchange_policy_delete_and_grant_revoke_cut_access() {
    let f = Fixture::start().await;
    let ok = exchange(&f.app, &f.handle(), &f.token("refs/heads/main")).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.raw);
    assert_eq!(f.grants().await.as_array().unwrap().len(), 1);

    // Revoking the grant leaves nothing for the minted (or any later) token to use.
    let d = call(
        &f.app,
        "DELETE",
        &format!("/v1/agents/{}/grants/{}", f.agent, f.grant),
        Some(f.org),
        None,
    )
    .await;
    assert_eq!(d.status, StatusCode::NO_CONTENT);
    assert_eq!(f.grants().await, json!([]));

    // Deleting the policy stops further exchanges.
    let d = call(
        &f.app,
        "DELETE",
        &format!("/v1/workload-identities/{}", f.policy),
        Some(f.org),
        None,
    )
    .await;
    assert_eq!(d.status, StatusCode::NO_CONTENT);
    let r = exchange(&f.app, &f.handle(), &f.token("refs/heads/main")).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.raw);
}

/// Agent data model v2: past the mapped agent's absolute end (`agents.expires_at`) a valid workload token gets no
/// agent token, with the same 401 as every other refusal.
#[tokio::test]
async fn workload_exchange_refuses_an_agent_past_its_end() {
    let f = Fixture::start().await;
    let ok = exchange(&f.app, &f.handle(), &f.token("refs/heads/main")).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.raw);

    let mut c = f.pg.admin().await;
    sql::query("UPDATE agents SET expires_at = now() - interval '1 second' WHERE id = $1")
        .bind(f.agent)
        .execute(&mut c)
        .await
        .unwrap();
    c.close().await.unwrap();
    let r = exchange(&f.app, &f.handle(), &f.token("refs/heads/main")).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.raw);
}

/// Agent data model v2, slice V2c: a trust policy's mapping is a live `workload` credential of its agent; the exchange
/// needs it, stamps its use, and deleting the policy revokes it (kept, not deleted).
#[tokio::test]
async fn workload_exchange_reads_the_workload_credential() {
    let f = Fixture::start().await;
    let live = async || -> Vec<(bool, bool)> {
        let mut c = f.pg.admin().await;
        let rows = sql::query_as(
            "SELECT revoked_at IS NOT NULL, last_used_at IS NOT NULL FROM agent_credentials \
             WHERE agent_id = $1 AND kind = 'workload'",
        )
        .bind(f.agent)
        .fetch_all(&mut c)
        .await
        .unwrap();
        c.close().await.unwrap();
        rows
    };
    assert_eq!(live().await, [(false, false)]);
    let ok = exchange(&f.app, &f.handle(), &f.token("refs/heads/main")).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.raw);
    assert_eq!(live().await, [(false, true)]);

    // A revoked credential stops the exchange though the policy stays.
    let mut c = f.pg.admin().await;
    sql::query(
        "UPDATE agent_credentials SET revoked_at = now() WHERE agent_id = $1 AND kind = 'workload'",
    )
    .bind(f.agent)
    .execute(&mut c)
    .await
    .unwrap();
    let r = exchange(&f.app, &f.handle(), &f.token("refs/heads/main")).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.raw);
    sql::query(
        "UPDATE agent_credentials SET revoked_at = NULL WHERE agent_id = $1 AND kind = 'workload'",
    )
    .bind(f.agent)
    .execute(&mut c)
    .await
    .unwrap();
    c.close().await.unwrap();

    // Deleting the policy revokes its credential and keeps the row.
    let d = call(
        &f.app,
        "DELETE",
        &format!("/v1/workload-identities/{}", f.policy),
        Some(f.org),
        None,
    )
    .await;
    assert_eq!(d.status, StatusCode::NO_CONTENT, "{}", d.raw);
    assert_eq!(live().await, [(true, true)]);
    // Deleting the agent then takes its credentials along (into deleted_rows).
    let d = call(
        &f.app,
        "DELETE",
        &format!("/v1/agents/{}", f.agent),
        Some(f.org),
        None,
    )
    .await;
    assert_eq!(d.status, StatusCode::NO_CONTENT, "{}", d.raw);
    assert!(live().await.is_empty());
}

#[tokio::test]
async fn workload_exchange_unconfigured_is_503_and_private_issuers_are_refused_at_create() {
    // No verifier: the exchange answers 503 before touching the database.
    let app = app::build(
        AppState::new(
            true,
            Arc::new(ReadyFlag::new(true)),
            common::unreachable_db(),
        )
        .with_agent_signer(signer()),
    );
    let r = exchange(
        &app,
        &encode_handle(Uuid::now_v7(), Uuid::now_v7()),
        "x.y.z",
    )
    .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.raw);

    // Create-time issuer check (default access: public https only).
    let pg = common::Pg::migrated().await;
    let app = app::build(state(
        pg.app_db(PoolSettings::default()),
        IssuerAccess::default(),
        AbuseLimits::default(),
    ));
    let org = org_id(
        &pg,
        call(&app, "POST", "/v1/orgs", None, Some(json!({"name": "a"}))).await,
    )
    .await;
    let agent = {
        let r = call(
            &app,
            "POST",
            "/v1/agents",
            Some(org),
            Some(json!({"name": "ci"})),
        )
        .await;
        r.body["agent"]["id"].as_str().unwrap().to_owned()
    };
    for issuer in [
        "https://127.0.0.1",
        "https://169.254.169.254",
        "https://10.0.0.5/realm",
        "https://[::1]",
    ] {
        let r = call(
            &app,
            "POST",
            "/v1/workload-identities",
            Some(org),
            Some(json!({
                "name": "k8s", "issuer_kind": "oidc", "issuer": issuer, "audience": AUD,
                "agent_id": agent,
                "conditions": [{"claim": "sub", "pattern": "system:serviceaccount:prod:deployer"}],
            })),
        )
        .await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{issuer}: {}",
            r.raw
        );
        assert_eq!(r.body["type"], "urn:locksmith:problem:unprocessable");
    }
}

/// An exchange request as if it came from `ip` (what `axum::serve` with connect info adds).
async fn exchange_from(app: &Router, ip: &str, policy: &str, token: &str) -> Reply {
    let mut req = Request::builder()
        .method("POST")
        .uri("/v1/workload-tokens")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({ "policy": policy, "token": token }).to_string(),
        ))
        .unwrap();
    let addr: std::net::SocketAddr = format!("{ip}:40000").parse().unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(addr));
    send(app, req).await
}
