//! S4 tasks 1.1-1.3: agents, grants, enrollment secrets, agent tokens, the JWKS and the
//! internal grants lookup. Tests without a database use a pool that never connects; the rest use
//! a throwaway `postgres:18` container (testcontainers; needs Docker). Each test starts its own.

mod common;

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use ls_control_plane::agent_token::{
    AUDIENCE, AgentClaims, AgentTokenSigner, JwkSet, VerifyError, verify,
};
use ls_control_plane::app::{self, AppState};
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::db::{Database, PoolSettings, sql};
use ls_control_plane::readiness::ReadyFlag;
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx_core::connection::Connection;
use time::OffsetDateTime;
use tower::ServiceExt;
use uuid::Uuid;
use zeroize::Zeroizing;

// Test-only values.
const SERVICE_TOKEN: &str = "test-only-gateway-service-token-0123456789";
const SEED: [u8; 32] = [0x5a; 32];

fn signer() -> AgentTokenSigner {
    AgentTokenSigner::from_seed(Zeroizing::new(SEED)).unwrap()
}

fn state(db: Database, with_signer: bool) -> AppState {
    let s = AppState::new(true, Arc::new(ReadyFlag::new(true)), db)
        .with_service_token(ServiceToken::new(SecretString::from(SERVICE_TOKEN)));
    if with_signer {
        s.with_agent_signer(signer())
    } else {
        s
    }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
    raw: String,
}

async fn send(app: &Router, req: Request<Body>) -> Reply {
    let resp = app.clone().oneshot(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        raw: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

/// A request as `org` through dev auth (or no org binding when `None`).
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

/// `GET` an internal route with the service token, acting for `org`.
async fn internal(app: &Router, uri: &str, org: Uuid, token: Option<&str>) -> Reply {
    let mut b = Request::builder()
        .uri(uri)
        .header("x-locksmith-org", org.to_string());
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    send(app, b.body(Body::empty()).unwrap()).await
}

async fn mint(app: &Router, secret: &str) -> Reply {
    call(
        app,
        "POST",
        "/v1/agent-tokens",
        None,
        Some(json!({ "enrollment_secret": secret })),
    )
    .await
}

fn assert_problem(r: &Reply, status: StatusCode, slug: &str) {
    assert_eq!(r.status, status, "{}", r.raw);
    assert_eq!(r.body["type"], format!("urn:locksmith:problem:{slug}"));
}

fn keys(v: &Value) -> Vec<&str> {
    let mut k: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    k.sort_unstable();
    k
}

/// One org with a project, an environment and a secret.
struct Tenant {
    org: Uuid,
    secret: Uuid,
    secret_uri: String,
}

struct Fixture {
    app: Router,
    pg: common::Pg,
    a: Tenant,
    b: Tenant,
}

impl Fixture {
    async fn start() -> Self {
        let pg = common::Pg::migrated().await;
        let app = app::build(state(pg.app_db(PoolSettings::default()), true));
        let a = Self::tenant(&app, &pg, "org-a").await;
        let b = Self::tenant(&app, &pg, "org-b").await;
        Self { app, pg, a, b }
    }

    async fn tenant(app: &Router, pg: &common::Pg, name: &str) -> Tenant {
        let r = call(app, "POST", "/v1/orgs", None, Some(json!({ "name": name }))).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
        let org: Uuid = pg.internal_id(r.body["id"].as_str().unwrap()).await;
        let id = |r: Reply| {
            assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
            r.body["id"].as_str().unwrap().to_owned()
        };
        let p = id(call(
            app,
            "POST",
            "/v1/projects",
            Some(org),
            Some(json!({"name": "p"})),
        )
        .await);
        let e = id(call(
            app,
            "POST",
            &format!("/v1/projects/{p}/environments"),
            Some(org),
            Some(json!({"name": "dev"})),
        )
        .await);
        let secret_uri = format!("/v1/projects/{p}/environments/{e}/secrets");
        let s = id(call(
            app,
            "POST",
            &secret_uri,
            Some(org),
            Some(json!({"name": "UPSTREAM_KEY"})),
        )
        .await);
        Tenant {
            org,
            secret: s.parse().unwrap(),
            secret_uri: format!("{secret_uri}/{s}"),
        }
    }

    /// Register an agent; returns its id and enrollment secret.
    async fn agent(&self, org: Uuid, name: &str) -> (Uuid, String) {
        let r = call(
            &self.app,
            "POST",
            "/v1/agents",
            Some(org),
            Some(json!({ "name": name })),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
        (
            r.body["agent"]["id"].as_str().unwrap().parse().unwrap(),
            r.body["enrollment_secret"].as_str().unwrap().to_owned(),
        )
    }

    async fn grant(&self, org: Uuid, agent: Uuid, body: Value) -> Reply {
        call(
            &self.app,
            "POST",
            &format!("/v1/agents/{agent}/grants"),
            Some(org),
            Some(body),
        )
        .await
    }

    /// Every row of every table as text, read as the superuser (bypasses RLS).
    async fn dump_text(&self) -> String {
        let mut c = self.pg.admin().await;
        let tables: Vec<String> = sql::query_scalar(
            "SELECT tablename::text FROM pg_tables WHERE schemaname = 'public' ORDER BY 1",
        )
        .fetch_all(&mut c)
        .await
        .unwrap();
        let mut out = String::new();
        for table in tables {
            let rows: Vec<String> = sql::query_scalar(sqlx_core::sql_str::AssertSqlSafe(format!(
                "SELECT t::text FROM {table} t"
            )))
            .fetch_all(&mut c)
            .await
            .unwrap();
            out.push_str(&rows.join("\n"));
            out.push('\n');
        }
        c.close().await.unwrap();
        out
    }
}

/// Decode a JWT payload without verifying it (to inspect the claim names).
fn payload(token: &str) -> Value {
    let part = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

/// Scenario "one-time enrollment secret": registration shows it once (no-store), no read path
/// returns it, the database holds only an Argon2id hash, and rotation replaces it. Nothing logs
/// the secret or a minted token.
#[tokio::test]
async fn enrollment_secret_is_shown_once_and_stored_only_as_a_hash() {
    let capture = common::capture_logs();

    let f = Fixture::start().await;
    let r = call(
        &f.app,
        "POST",
        "/v1/agents",
        Some(f.a.org),
        Some(json!({ "name": "claude-code", "description": "laptop" })),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_eq!(keys(&r.body), ["agent", "enrollment_secret"]);
    assert_eq!(
        keys(&r.body["agent"]),
        [
            "created_at",
            "description",
            "expires_at",
            "id",
            "kind",
            "last_used_at",
            "limits",
            "name",
            "owner_user_id",
            "updated_at"
        ]
    );
    let agent: Uuid = r.body["agent"]["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(agent.get_version_num(), 7);
    assert_eq!(
        r.headers["location"].to_str().unwrap(),
        format!("/v1/agents/{agent}")
    );
    let secret = r.body["enrollment_secret"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("lse_") && secret.len() > 80);
    let secret_body = &secret["lse_".len()..];

    // No read path returns it, nor the hash.
    let got = call(
        &f.app,
        "GET",
        &format!("/v1/agents/{agent}"),
        Some(f.a.org),
        None,
    )
    .await;
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(
        keys(&got.body),
        [
            "created_at",
            "description",
            "expires_at",
            "id",
            "kind",
            "last_used_at",
            "limits",
            "name",
            "owner_user_id",
            "updated_at"
        ]
    );
    let listed = call(&f.app, "GET", "/v1/agents", Some(f.a.org), None).await;
    assert_eq!(listed.body["items"].as_array().unwrap().len(), 1);
    for raw in [&got.raw, &listed.raw] {
        assert!(
            !raw.contains(secret_body) && !raw.contains("argon2"),
            "{raw}"
        );
    }

    // The database holds an Argon2id hash and no copy of the secret.
    let dump = f.dump_text().await;
    assert!(!dump.contains(secret_body));
    let mut c = f.pg.admin().await;
    let hash: String = sql::query_scalar(
        "SELECT secret_hash FROM agent_credentials WHERE agent_id = $1 AND revoked_at IS NULL",
    )
    .bind(agent)
    .fetch_one(&mut c)
    .await
    .unwrap();
    c.close().await.unwrap();
    assert!(
        hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
        "{hash}"
    );

    // The secret exchanges for a token.
    let t = mint(&f.app, &secret).await;
    assert_eq!(t.status, StatusCode::OK, "{}", t.raw);
    let token = t.body["access_token"].as_str().unwrap().to_owned();

    // Rotation: a new secret, shown once; the old one stops working at once.
    let rotated = call(
        &f.app,
        "POST",
        &format!("/v1/agents/{agent}/enrollment-secret"),
        Some(f.a.org),
        None,
    )
    .await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.raw);
    assert_eq!(rotated.headers["cache-control"], "no-store");
    let new_secret = rotated.body["enrollment_secret"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(new_secret, secret);
    assert_problem(
        &mint(&f.app, &secret).await,
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
    );
    assert_eq!(mint(&f.app, &new_secret).await.status, StatusCode::OK);

    // Unknown fields are refused: the secret cannot be chosen by the caller.
    let r = call(
        &f.app,
        "POST",
        "/v1/agents",
        Some(f.a.org),
        Some(json!({ "name": "x", "enrollment_secret": "lse_mine" })),
    )
    .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "validation");

    let logs = capture.contents();
    let all_logs = capture.all_contents();
    assert!(logs.contains("agent token minted"), "{logs}");
    for needle in [
        secret_body,
        &new_secret["lse_".len()..],
        token.as_str(),
        &hash,
    ] {
        assert!(!all_logs.contains(needle), "logs leak a credential");
    }
}

/// Agent data model v2, slice V1: an agent made with an enrollment secret is a `service` agent with no owner, it may
/// carry an absolute end (`expires_at`, in the future), and past that end it gets no token and the gateway's
/// agent-access answer lists it as blocked. Use stamps `last_used_at`.
#[tokio::test]
async fn agent_identities_have_a_kind_and_an_absolute_end() {
    let f = Fixture::start().await;
    let r = call(
        &f.app,
        "POST",
        "/v1/agents",
        Some(f.a.org),
        Some(json!({ "name": "ci" })),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    assert_eq!(r.body["agent"]["kind"], "agent_identity");
    assert_eq!(r.body["agent"]["owner_user_id"], Value::Null);
    assert_eq!(r.body["agent"]["expires_at"], Value::Null);
    assert_eq!(r.body["agent"]["last_used_at"], Value::Null);

    // An end in the past is refused.
    let past = call(
        &f.app,
        "POST",
        "/v1/agents",
        Some(f.a.org),
        Some(json!({ "name": "old", "expires_at": "2020-01-01T00:00:00Z" })),
    )
    .await;
    assert_problem(&past, StatusCode::BAD_REQUEST, "validation");

    let end = OffsetDateTime::now_utc() + time::Duration::days(30);
    let end_text = end
        .replace_nanosecond(0)
        .unwrap()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let r = call(
        &f.app,
        "POST",
        "/v1/agents",
        Some(f.a.org),
        Some(json!({ "name": "build", "expires_at": end_text })),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    let got = OffsetDateTime::parse(
        r.body["agent"]["expires_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert_eq!(got.unix_timestamp(), end.unix_timestamp());
    let agent: Uuid = r.body["agent"]["id"].as_str().unwrap().parse().unwrap();
    let secret = r.body["enrollment_secret"].as_str().unwrap().to_owned();

    // Before its end it works and is not blocked.
    assert_eq!(mint(&f.app, &secret).await.status, StatusCode::OK);

    // A gateway heartbeat stamps its last use, at most once a minute.
    let last_used = async || -> Option<OffsetDateTime> {
        let mut c = f.pg.admin().await;
        let t: Option<OffsetDateTime> =
            sql::query_scalar("SELECT last_used_at FROM agents WHERE id = $1")
                .bind(agent)
                .fetch_one(&mut c)
                .await
                .unwrap();
        c.close().await.unwrap();
        t
    };
    let heartbeat = async || {
        let req = Request::builder()
            .method("POST")
            .uri("/internal/v1/agent-sessions")
            .header("authorization", format!("Bearer {SERVICE_TOKEN}"))
            .header("x-locksmith-org", f.a.org.to_string())
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"items": [{"agent_id": agent, "token_jti": Uuid::now_v7(), "kind": "http",
                                  "slug": "api", "calls": 1}]})
                .to_string(),
            ))
            .unwrap();
        let r = send(&f.app, req).await;
        assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.raw);
    };
    assert_eq!(last_used().await, None);
    heartbeat().await;
    let first = last_used().await.expect("stamped");
    heartbeat().await;
    assert_eq!(last_used().await, Some(first));
    let mut c = f.pg.admin().await;
    sql::query("UPDATE agents SET last_used_at = now() - interval '2 minutes' WHERE id = $1")
        .bind(agent)
        .execute(&mut c)
        .await
        .unwrap();
    c.close().await.unwrap();
    heartbeat().await;
    assert!(last_used().await.unwrap() > first - time::Duration::seconds(1));
    let access = internal(
        &f.app,
        "/internal/v1/agent-access",
        f.a.org,
        Some(SERVICE_TOKEN),
    )
    .await;
    assert_eq!(access.status, StatusCode::OK, "{}", access.raw);
    assert!(!access.raw.contains(&agent.to_string()), "{}", access.raw);

    // Its end passes: no token, and the gateway drops it.
    let mut c = f.pg.admin().await;
    sql::query("UPDATE agents SET expires_at = now() - interval '1 second' WHERE id = $1")
        .bind(agent)
        .execute(&mut c)
        .await
        .unwrap();
    c.close().await.unwrap();
    assert_problem(
        &mint(&f.app, &secret).await,
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
    );
    let access = internal(
        &f.app,
        "/internal/v1/agent-access",
        f.a.org,
        Some(SERVICE_TOKEN),
    )
    .await;
    let blocked: Vec<&str> = access.body["blocked_agents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(blocked, [agent.to_string()]);
}

/// For an agent that signs in with a CI or cloud identity: there is no secret to keep out of a Terraform state file.
#[tokio::test]
async fn an_agent_may_be_registered_without_an_enrollment_secret() {
    let f = Fixture::start().await;
    let register =
        async |body: Value| call(&f.app, "POST", "/v1/agents", Some(f.a.org), Some(body)).await;
    let r = register(json!({ "name": "keyless", "with_enrollment_secret": false })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    assert_eq!(r.body["enrollment_secret"], "");
    let agent = r.body["agent"]["id"].as_str().unwrap().to_owned();
    let mut c = f.pg.admin().await;
    let credentials: i64 = sql::query_scalar("SELECT count(*) FROM agent_credentials")
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(credentials, 0);
    c.close().await.unwrap();

    // One can still be made later, and it works.
    let r = call(
        &f.app,
        "POST",
        &format!("/v1/agents/{agent}/enrollment-secret"),
        Some(f.a.org),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    let secret = r.body["enrollment_secret"].as_str().unwrap();
    assert_eq!(mint(&f.app, secret).await.status, StatusCode::OK);

    // An address list limits the secret, so it is refused rather than dropped.
    let body = json!({ "name": "limited", "with_enrollment_secret": false, "allowed_cidrs": ["203.0.113.0/24"] });
    assert_eq!(register(body).await.status, StatusCode::BAD_REQUEST);
}

/// Agent data model v2, slice V2a: an agent's enrollment secret is its live `secret` credential; rotating it revokes
/// that credential (kept, not deleted) and starts a new one; minting stamps the live one's `last_used_at`.
#[tokio::test]
async fn enrollment_secrets_are_agent_credentials() {
    let f = Fixture::start().await;
    let (agent, secret) = f.agent(f.a.org, "ci").await;
    let creds = async || -> Vec<(String, String, bool, bool)> {
        let mut c = f.pg.admin().await;
        let rows = sql::query_as(
            "SELECT cr.kind, cr.public_id, cr.revoked_at IS NOT NULL, cr.last_used_at IS NOT NULL \
             FROM agent_credentials cr WHERE cr.agent_id = $1 ORDER BY cr.created_at, cr.id",
        )
        .bind(agent)
        .fetch_all(&mut c)
        .await
        .unwrap();
        c.close().await.unwrap();
        rows
    };
    let first = creds().await;
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].0, "secret");
    assert!(first[0].1.starts_with("acr_"));
    assert!(!first[0].2 && !first[0].3);

    assert_eq!(mint(&f.app, &secret).await.status, StatusCode::OK);
    assert!(creds().await[0].3, "minting stamps last_used_at");

    let rotated = call(
        &f.app,
        "POST",
        &format!("/v1/agents/{agent}/enrollment-secret"),
        Some(f.a.org),
        None,
    )
    .await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.raw);
    let new_secret = rotated.body["enrollment_secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let after = creds().await;
    assert_eq!(after.len(), 2);
    assert!(after[0].2, "the old credential is revoked");
    assert!(!after[1].2 && after[1].0 == "secret");
    assert_problem(
        &mint(&f.app, &secret).await,
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
    );
    assert_eq!(mint(&f.app, &new_secret).await.status, StatusCode::OK);

    // A credential revoked directly stops the secret too.
    let mut c = f.pg.admin().await;
    sql::query("UPDATE agent_credentials SET revoked_at = now() WHERE agent_id = $1")
        .bind(agent)
        .execute(&mut c)
        .await
        .unwrap();
    c.close().await.unwrap();
    assert_problem(
        &mint(&f.app, &new_secret).await,
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
    );
}

/// A session row: id, `token_jti`, `earlier_jtis`, `credential_id`, calls, revoked.
type SessionRow = (Uuid, Uuid, Vec<Uuid>, Option<Uuid>, i64, bool);

/// The `jti` of an agent token, read from its claims (the test signs nothing).
fn jti_of(token: &str) -> Uuid {
    let claims = token.split('.').nth(1).unwrap();
    let raw = URL_SAFE_NO_PAD.decode(claims).unwrap();
    let v: Value = serde_json::from_slice(&raw).unwrap();
    v["jti"].as_str().unwrap().parse().unwrap()
}

/// Agent data model v2, slice V3: a session is one connection. The token mint opens it on the credential, a new
/// token with the same credential continues it (every replaced token that can still verify stays known in
/// `earlier_jtis`, so a late heartbeat for any of them lands on the same row), revoking it refuses all of its tokens, and the next token after a revoke
/// or with a new credential starts a new session.
#[tokio::test]
async fn a_session_is_one_connection_through_every_refresh() {
    let f = Fixture::start().await;
    let (agent, secret) = f.agent(f.a.org, "conn").await;
    let sessions = async || -> Vec<SessionRow> {
        let mut c = f.pg.admin().await;
        let rows = sql::query_as(
            "SELECT s.id, s.token_jti, s.earlier_jtis, s.credential_id, s.calls, s.revoked_at IS NOT NULL \
             FROM agent_sessions s WHERE s.agent_id = $1 ORDER BY s.started_at, s.id",
        )
        .bind(agent)
        .fetch_all(&mut c)
        .await
        .unwrap();
        c.close().await.unwrap();
        rows
    };
    let live_credential = async || -> Uuid {
        let mut c = f.pg.admin().await;
        let id = sql::query_scalar(
            "SELECT id FROM agent_credentials WHERE agent_id = $1 AND revoked_at IS NULL",
        )
        .bind(agent)
        .fetch_one(&mut c)
        .await
        .unwrap();
        c.close().await.unwrap();
        id
    };
    let token = async |secret: &str| -> Uuid {
        let r = mint(&f.app, secret).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
        jti_of(r.body["access_token"].as_str().unwrap())
    };
    let heartbeat = async |jti: Uuid| {
        let req = Request::builder()
            .method("POST")
            .uri("/internal/v1/agent-sessions")
            .header("authorization", format!("Bearer {SERVICE_TOKEN}"))
            .header("x-locksmith-org", f.a.org.to_string())
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"items": [{"agent_id": agent, "token_jti": jti, "kind": "http", "slug": "api",
                                  "calls": 1}]})
                .to_string(),
            ))
            .unwrap();
        let r = send(&f.app, req).await;
        assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.raw);
    };

    // The first token opens the session on the live credential.
    let credential = live_credential().await;
    let first = token(&secret).await;
    let s = sessions().await;
    assert_eq!(s.len(), 1);
    assert_eq!(
        (s[0].1, s[0].2.clone(), s[0].3),
        (first, vec![], Some(credential))
    );

    // Refreshes continue it, early ones too (a client that refreshes before its token expires, or two processes
    // sharing the secret): a heartbeat for any of its live tokens lands on it.
    let second = token(&secret).await;
    let third = token(&secret).await;
    let s = sessions().await;
    assert_eq!(s.len(), 1, "{s:?}");
    assert_eq!((s[0].1, s[0].2.clone()), (third, vec![first, second]));
    heartbeat(first).await;
    heartbeat(second).await;
    heartbeat(third).await;
    let s = sessions().await;
    assert_eq!((s.len(), s[0].4), (1, 3));

    // Revoked: all three tokens are refused.
    let session_p = f.pg.public_id("agent_sessions", s[0].0).await;
    let r = call(
        &f.app,
        "POST",
        &format!("/v1/agent-sessions/{session_p}/revoke"),
        Some(f.a.org),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.raw);
    let access = internal(
        &f.app,
        "/internal/v1/agent-access",
        f.a.org,
        Some(SERVICE_TOKEN),
    )
    .await;
    let mut revoked: Vec<Uuid> =
        serde_json::from_value(access.body["revoked_jtis"].clone()).unwrap();
    revoked.sort_unstable();
    let mut all = vec![first, second, third];
    all.sort_unstable();
    assert_eq!(revoked, all);

    // The next token is a new connection; so is a token from a new credential.
    let after_revoke = token(&secret).await;
    let rotated = call(
        &f.app,
        "POST",
        &format!("/v1/agents/{agent}/enrollment-secret"),
        Some(f.a.org),
        None,
    )
    .await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.raw);
    let new_secret = rotated.body["enrollment_secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let fresh = token(&new_secret).await;
    let s = sessions().await;
    assert_eq!(s.len(), 3, "{s:?}");
    assert_eq!((s[1].1, s[1].3), (after_revoke, Some(credential)));
    assert_eq!((s[2].1, s[2].3), (fresh, Some(live_credential().await)));
    assert!(s[0].5 && !s[1].5 && !s[2].5);

    // A token the mint never recorded (minted before this slice) gets a session of its own from the heartbeat.
    heartbeat(Uuid::now_v7()).await;
    let s = sessions().await;
    assert_eq!((s.len(), s[3].3), (4, None));
}

/// A session keeps every earlier token that can still verify: once its newest token is past its expiry the list
/// starts over, and a session whose list is full is not continued (the next token starts a new session), so no live
/// token drops out of its session.
#[tokio::test]
async fn a_session_never_loses_a_token_that_still_verifies() {
    let f = Fixture::start().await;
    let (agent, secret) = f.agent(f.a.org, "busy").await;
    let set = async |sql_text: &'static str| {
        let mut c = f.pg.admin().await;
        sql::query(sql_text)
            .bind(agent)
            .execute(&mut c)
            .await
            .unwrap();
        c.close().await.unwrap();
    };
    let rows = async || -> Vec<(Uuid, Vec<Uuid>)> {
        let mut c = f.pg.admin().await;
        let r = sql::query_as(
            "SELECT token_jti, earlier_jtis FROM agent_sessions WHERE agent_id = $1 ORDER BY started_at, id",
        )
        .bind(agent)
        .fetch_all(&mut c)
        .await
        .unwrap();
        c.close().await.unwrap();
        r
    };
    let token = async || -> Uuid {
        let r = mint(&f.app, &secret).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
        jti_of(r.body["access_token"].as_str().unwrap())
    };
    let first = token().await;
    // Its newest token long expired (but within the grace to continue): the next token continues the session and
    // keeps none of the expired ones.
    set("UPDATE agent_sessions SET expires_at = now() - interval '5 minutes' WHERE agent_id = $1")
        .await;
    let second = token().await;
    assert_eq!(rows().await, vec![(second, vec![])]);
    let _ = first;
    // A full list: the next token starts a new session.
    set(
        "UPDATE agent_sessions SET earlier_jtis = ARRAY(SELECT uuidv7() FROM generate_series(1, 32)) \
         WHERE agent_id = $1",
    )
    .await;
    let third = token().await;
    let r = rows().await;
    assert_eq!(r.len(), 2, "{r:?}");
    assert_eq!((r[0].0, r[0].1.len()), (second, 32));
    assert_eq!(r[1], (third, vec![]));
}

/// Agent data model v2, slice V5: limits on an agent and on one grant are validated, recorded and served to the
/// gateway with the grant (the agent's first, then the grant's); `null` takes them off.
#[tokio::test]
async fn limits_on_an_agent_and_a_grant_reach_the_gateway() {
    let f = Fixture::start().await;
    let (agent, _) = f.agent(f.a.org, "limited").await;
    let r = f
        .grant(f.a.org, agent, json!({ "secret_id": f.a.secret }))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    assert!(r.body["limits"].is_null());
    let grant: Uuid = r.body["id"].as_str().unwrap().parse().unwrap();
    let put =
        async |uri: String, body: Value| call(&f.app, "PUT", &uri, Some(f.a.org), Some(body)).await;
    let agent_uri = format!("/v1/agents/{agent}/limits");
    let grant_uri = format!("/v1/agents/{agent}/grants/{grant}/limits");
    // What a build that decides on the server sees: the same grants, and whether rules apply.
    let relay_use = async |secret: Uuid| {
        let mut c = f.pg.admin().await;
        ls_control_plane::api::agent_reach::relay_use(
            &mut c,
            std::sync::Arc::new(ls_control_plane::project_access::OpenAccess),
            f.a.org,
            agent,
            secret,
        )
        .await
        .unwrap()
    };
    let used = relay_use(f.a.secret).await.expect("a grant");
    assert!(!used.limited);
    // An agent identity's grant ends by itself (GP-7).
    assert!(used.expires_at.is_some());
    assert_eq!(relay_use(f.b.secret).await, None);
    // A blocked agent keeps its grants and may use none of them.
    for (until, usable) in [("infinity", false), ("-infinity", true)] {
        let mut c = f.pg.admin().await;
        sql::query("UPDATE agents SET blocked_until = $2::timestamptz WHERE id = $1")
            .bind(agent)
            .bind(until)
            .execute(&mut c)
            .await
            .unwrap();
        assert_eq!(relay_use(f.a.secret).await.is_some(), usable);
    }
    let only_get = json!({"v": 1, "rules": [{"methods": ["GET"], "effect": "allow"}]});
    let approve_refunds = json!({"v": 1, "rules": [
        {"methods": ["POST"], "paths": ["/v1/refunds*"], "effect": "approve"},
        {"effect": "allow", "rate": {"max": 60, "per": "minute"}},
    ]});
    for bad in [
        json!({"limits": {"v": 2, "rules": []}}),
        json!({"limits": {"v": 1, "rules": [{"methods": ["TRACE"], "effect": "allow"}]}}),
        json!({"limits": {"v": 1, "rules": [{"paths": ["no-slash"], "effect": "allow"}]}}),
        json!({"limits": {"v": 1, "rules": [{"effect": "allow"}]}, "extra": 1}),
    ] {
        assert_problem(
            &put(agent_uri.clone(), bad).await,
            StatusCode::BAD_REQUEST,
            "validation",
        );
    }
    let r = put(agent_uri.clone(), json!({ "limits": only_get })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(r.body["limits"], only_get);
    assert!(relay_use(f.a.secret).await.unwrap().limited);
    let r = put(grant_uri.clone(), json!({ "limits": approve_refunds })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(r.body["limits"], approve_refunds);
    // An unknown grant is a 404.
    let r = put(
        format!("/v1/agents/{agent}/grants/{}/limits", Uuid::now_v7()),
        json!({ "limits": null }),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.raw);

    let lookup = internal(
        &f.app,
        &format!("/internal/v1/agents/{agent}/grants"),
        f.a.org,
        Some(SERVICE_TOKEN),
    )
    .await;
    assert_eq!(lookup.status, StatusCode::OK, "{}", lookup.raw);
    assert_eq!(
        lookup.body["items"][0]["limits"],
        json!([only_get, approve_refunds])
    );

    // Taking the agent's limits off leaves the grant's.
    let r = put(agent_uri.clone(), json!({ "limits": null })).await;
    assert!(r.body["limits"].is_null(), "{}", r.raw);
    let lookup = internal(
        &f.app,
        &format!("/internal/v1/agents/{agent}/grants"),
        f.a.org,
        Some(SERVICE_TOKEN),
    )
    .await;
    assert_eq!(lookup.body["items"][0]["limits"], json!([approve_refunds]));
    assert!(relay_use(f.a.secret).await.unwrap().limited);
    // What opened is in the ledger, kind by kind; version 1 rules refuse all four.
    let opens = json!({"v": 2, "rules": [], "git": "approve_push", "databases": "allow", "cloud": "approve",
                       "mcp": "rules"});
    let r = put(agent_uri, json!({ "limits": opens })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    let mut c = f.pg.admin().await;
    let said: Vec<Option<String>> = sql::query_scalar(
        "SELECT concat_ws(' ', attrs #>> '{limit_git,code}', attrs #>> '{limit_databases,code}', \
           attrs #>> '{limit_cloud,code}', attrs #>> '{limit_mcp,code}', attrs #>> '{reason,code}') \
         FROM audit_events WHERE org_id = $1 AND kind IN ('agent.limited', 'grant.limited') ORDER BY seq",
    )
    .bind(f.a.org)
    .fetch_all(&mut c)
    .await
    .unwrap();
    let said: Vec<&str> = said.iter().map(|s| s.as_deref().unwrap_or("")).collect();
    assert_eq!(
        said,
        [
            "deny deny deny deny",
            "deny deny deny deny",
            "cleared",
            "approve_push allow approve rules"
        ]
    );
    let kinds: Vec<String> = sql::query_scalar(
        "SELECT kind FROM audit_events WHERE org_id = $1 AND kind IN ('agent.limited', 'grant.limited') ORDER BY seq",
    )
    .bind(f.a.org)
    .fetch_all(&mut c)
    .await
    .unwrap();
    c.close().await.unwrap();
    assert_eq!(
        kinds,
        [
            "agent.limited",
            "grant.limited",
            "agent.limited",
            "agent.limited"
        ]
    );
}

/// Agent data model v2, slice V6: a relay call a limits rule holds opens an approval (once, however often the agent
/// tries); a person lets that exact call through once, or every call the rule holds for a while, or refuses it for an
/// hour. Each ask and each decision is in the ledger.
#[tokio::test]
async fn a_held_relay_call_waits_for_a_persons_yes() {
    let f = Fixture::start().await;
    let (agent, _) = f.agent(f.a.org, "careful").await;
    let rule = "a".repeat(64);
    let post = async |path: &str, body: Value| -> Reply {
        let req = Request::builder()
            .method("POST")
            .uri(path)
            .header("authorization", format!("Bearer {SERVICE_TOKEN}"))
            .header("x-locksmith-org", f.a.org.to_string())
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        send(&f.app, req).await
    };
    let hold_with = async |payload: &str, secret: Uuid| -> Reply {
        post(
            "/internal/v1/gateway/relay-approvals",
            json!({"agent_id": agent, "secret_id": secret, "rule_sha256": rule,
                   "payload_sha256": payload, "target_sha256": "d".repeat(64),
                   "preview": {"method": "POST", "host": "api.stripe.com", "path": "/v1/refunds",
                               "query": {"text": "expand=all\nsig=[REDACTED]", "truncated": false,
                                         "redacted": true},
                               "headers": [{"name": "stripe-account", "text": "acct_12"}],
                               "headers_truncated": true,
                               "body": {"text": "{\n  \"amount\": 4200\n}", "bytes": 15,
                                        "truncated": false, "redacted": false}}}),
        )
        .await
    };
    let hold = async |payload: &str| -> Reply { hold_with(payload, f.a.secret).await };
    let outcome = |r: &Reply| r.body["outcome"].as_str().unwrap_or("").to_owned();
    let one = "1".repeat(64);
    let two = "2".repeat(64);

    // The first held call opens an approval; the same call again names it.
    let r = hold(&one).await;
    assert_eq!(
        (r.status, outcome(&r)),
        (StatusCode::OK, "waiting".into()),
        "{}",
        r.raw
    );
    let first = r.body["approval_id"].as_str().unwrap().to_owned();
    assert!(first.starts_with("apv_") || first.len() == 36, "{first}");
    assert_eq!(hold(&one).await.body["approval_id"], first.as_str());

    // People see it, with what the query, headers and body say.
    let list = call(
        &f.app,
        "GET",
        "/v1/agent-approvals?state=open",
        Some(f.a.org),
        None,
    )
    .await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.raw);
    let items = list.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{}", list.raw);
    assert_eq!(items[0]["preview"]["path"], "/v1/refunds");
    assert_eq!(
        items[0]["preview"]["body"]["text"],
        "{\n  \"amount\": 4200\n}"
    );
    assert_eq!(
        items[0]["preview"]["query"]["text"],
        "expand=all\nsig=[REDACTED]"
    );
    assert_eq!(
        items[0]["preview"]["headers"],
        json!([{"name": "stripe-account", "text": "acct_12"}])
    );
    assert_eq!(items[0]["preview"]["headers_truncated"], true);
    assert_eq!(items[0]["agent_name"], "careful");
    // Only the column the database empties holds them.
    let stored: String =
        ls_control_plane::db::sql::query_scalar("SELECT preview::text FROM agent_approvals")
            .fetch_one(&mut f.pg.admin().await)
            .await
            .unwrap();
    assert!(
        !stored.contains("acct_12") && !stored.contains("expand"),
        "{stored}"
    );

    // Let that exact call through once.
    let r = call(
        &f.app,
        "POST",
        &format!("/v1/agent-approvals/{first}/approve"),
        Some(f.a.org),
        Some(json!({})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(
        (r.body["state"].as_str(), r.body["approve_scope"].as_str()),
        (Some("approved"), Some("call"))
    );
    // What the call says goes the moment it is decided; the method, host and path stay.
    for gone in ["query", "headers", "headers_truncated", "body"] {
        assert!(r.body["preview"].get(gone).is_none(), "{gone}: {}", r.raw);
    }
    assert_eq!(r.body["preview"]["path"], "/v1/refunds");
    // The same call with another key is another approval (review of V6).
    let other_key: Uuid = {
        let r = call(
            &f.app,
            "POST",
            f.a.secret_uri.rsplit_once('/').unwrap().0,
            Some(f.a.org),
            Some(json!({"name": "OTHER_KEY"})),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
        r.body["id"].as_str().unwrap().parse().unwrap()
    };
    let r = hold_with(&one, other_key).await;
    assert_eq!(outcome(&r), "waiting", "{}", r.raw);
    assert_ne!(r.body["approval_id"], first.as_str());
    // Deleting the key takes its open approval along, and the kept copy has no body.
    let secrets = f.a.secret_uri.rsplit_once('/').unwrap().0;
    let gone = call(
        &f.app,
        "DELETE",
        &format!("{secrets}/{other_key}"),
        Some(f.a.org),
        None,
    )
    .await;
    assert!(gone.status.is_success(), "{}", gone.raw);
    let kept: Vec<String> = ls_control_plane::db::sql::query_scalar(
        "SELECT row::text FROM deleted_rows WHERE table_name = 'agent_approvals'",
    )
    .fetch_all(&mut f.pg.admin().await)
    .await
    .unwrap();
    assert_eq!(kept.len(), 1);
    assert!(!kept[0].contains("request_body"), "{}", kept[0]);
    assert!(!kept[0].contains("4200"), "{}", kept[0]);
    assert!(!kept[0].contains("acct_12"), "{}", kept[0]);
    let r = hold(&one).await;
    assert_eq!(
        (outcome(&r), r.body["approval_id"].as_str()),
        ("pass".into(), Some(first.as_str()))
    );
    // A pass the gateway didn't use (the call failed before it was sent) comes back, once.
    let release = json!({"agent_id": agent, "approval_id": first});
    let r = post(
        "/internal/v1/gateway/relay-approvals/release",
        release.clone(),
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.raw);
    assert_eq!(outcome(&hold(&one).await), "pass");
    // Used up: the next one asks again.
    let r = hold(&one).await;
    assert_eq!(outcome(&r), "waiting");
    let second = r.body["approval_id"].as_str().unwrap().to_owned();
    assert_ne!(second, first);
    // Deciding twice is a conflict.
    let again = call(
        &f.app,
        "POST",
        &format!("/v1/agent-approvals/{first}/deny"),
        Some(f.a.org),
        Some(json!({})),
    )
    .await;
    assert_problem(&again, StatusCode::CONFLICT, "conflict");

    // Refused: the same call is refused for a while without a new approval.
    let r = call(
        &f.app,
        "POST",
        &format!("/v1/agent-approvals/{second}/deny"),
        Some(f.a.org),
        Some(json!({"note": "not today"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    let r = hold(&one).await;
    assert_eq!(
        (outcome(&r), r.body["approval_id"].as_str()),
        ("denied".into(), Some(second.as_str()))
    );

    // Approving the rule lets every call it holds through, for its hours.
    let third = hold(&two).await.body["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();
    for bad in [
        json!({"scope": "rule", "hours": 25}),
        json!({"scope": "call", "hours": 2}),
    ] {
        assert_problem(
            &call(
                &f.app,
                "POST",
                &format!("/v1/agent-approvals/{third}/approve"),
                Some(f.a.org),
                Some(bad),
            )
            .await,
            StatusCode::BAD_REQUEST,
            "validation",
        );
    }
    let r = call(
        &f.app,
        "POST",
        &format!("/v1/agent-approvals/{third}/approve"),
        Some(f.a.org),
        Some(json!({"scope": "rule", "hours": 2})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(outcome(&hold(&two).await), "pass");
    assert_eq!(outcome(&hold(&"3".repeat(64)).await), "pass");

    let mut c = f.pg.admin().await;
    let kinds: Vec<String> = sql::query_scalar(
        "SELECT kind FROM audit_events WHERE org_id = $1 AND kind LIKE 'agent.approval%' ORDER BY seq",
    )
    .bind(f.a.org)
    .fetch_all(&mut c)
    .await
    .unwrap();
    c.close().await.unwrap();
    assert_eq!(
        kinds,
        [
            "agent.approval_requested",
            "agent.approval_decided",
            // The same call with the other key.
            "agent.approval_requested",
            "agent.approval_requested",
            "agent.approval_decided",
            "agent.approval_requested",
            "agent.approval_decided",
        ]
    );
}

/// Agent data model v2, slice V2b: an agent identity's enrollment secret ends after the workspace's service secret
/// length (365 days by default); past it no token; rotating renews it. An IP allow-list on the secret refuses callers
/// outside it and survives rotation.
#[tokio::test]
async fn agent_identity_secrets_end_and_may_be_limited_to_addresses() {
    let f = Fixture::start().await;
    let (agent, secret) = f.agent(f.a.org, "ci").await;
    let days_left = async || -> f64 {
        let mut c = f.pg.admin().await;
        let d: f64 = sql::query_scalar(
            "SELECT extract(epoch FROM expires_at - now())::float8 / 86400 FROM agent_credentials \
             WHERE agent_id = $1 AND revoked_at IS NULL",
        )
        .bind(agent)
        .fetch_one(&mut c)
        .await
        .unwrap();
        c.close().await.unwrap();
        d
    };
    assert!((364.9..=365.0).contains(&days_left().await));
    let mut c = f.pg.admin().await;
    sql::query(
        "UPDATE agent_credentials SET expires_at = now() - interval '1 second' WHERE agent_id = $1",
    )
    .bind(agent)
    .execute(&mut c)
    .await
    .unwrap();
    c.close().await.unwrap();
    assert_problem(
        &mint(&f.app, &secret).await,
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
    );
    let rotated = call(
        &f.app,
        "POST",
        &format!("/v1/agents/{agent}/enrollment-secret"),
        Some(f.a.org),
        None,
    )
    .await;
    let renewed = rotated.body["enrollment_secret"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!((364.9..=365.0).contains(&days_left().await));
    assert_eq!(mint(&f.app, &renewed).await.status, StatusCode::OK);

    // The allow-list: bad entries are refused.
    for bad in [
        json!(["nope"]),
        json!(["10.0.0.1/33"]),
        json!(["10.0.0.1/24"]),
    ] {
        let r = call(
            &f.app,
            "POST",
            "/v1/agents",
            Some(f.a.org),
            Some(json!({ "name": "bad", "allowed_cidrs": bad })),
        )
        .await;
        assert_problem(&r, StatusCode::BAD_REQUEST, "validation");
    }
    let r = call(
        &f.app,
        "POST",
        "/v1/agents",
        Some(f.a.org),
        Some(json!({ "name": "office", "allowed_cidrs": ["203.0.113.0/24", "2001:db8::1"] })),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    let office: Uuid = r.body["agent"]["id"].as_str().unwrap().parse().unwrap();
    let office_secret = r.body["enrollment_secret"].as_str().unwrap().to_owned();
    let mint_from = async |secret: &str, ip: Option<&str>| {
        let mut b = Request::builder()
            .method("POST")
            .uri("/v1/agent-tokens")
            .header("content-type", "application/json");
        if let Some(ip) = ip {
            b = b.header("x-forwarded-for", ip);
        }
        send(
            &f.app,
            b.body(Body::from(
                json!({ "enrollment_secret": secret }).to_string(),
            ))
            .unwrap(),
        )
        .await
        .status
    };
    assert_eq!(
        mint_from(&office_secret, Some("203.0.113.9")).await,
        StatusCode::OK
    );
    assert_eq!(
        mint_from(&office_secret, Some("2001:db8::1")).await,
        StatusCode::OK
    );
    assert_eq!(
        mint_from(&office_secret, Some("198.51.100.7")).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        mint_from(&office_secret, None).await,
        StatusCode::UNAUTHORIZED
    );
    // Kept over a rotation.
    let rotated = call(
        &f.app,
        "POST",
        &format!("/v1/agents/{office}/enrollment-secret"),
        Some(f.a.org),
        None,
    )
    .await;
    let office_secret = rotated.body["enrollment_secret"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        mint_from(&office_secret, Some("198.51.100.7")).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        mint_from(&office_secret, Some("203.0.113.200")).await,
        StatusCode::OK
    );
}

/// The exchange returns a 15-minute ML-DSA-44-Ed25519 JWT for audience `gateway` that verifies with the
/// served JWKS and carries only agent id, org id, audience and times.
#[tokio::test]
async fn token_exchange_mints_a_short_lived_gateway_token() {
    let f = Fixture::start().await;
    let (agent, secret) = f.agent(f.a.org, "ci").await;

    let r = mint(&f.app, &secret).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_eq!(
        keys(&r.body),
        ["access_token", "expires_at", "expires_in", "token_type"]
    );
    assert_eq!(r.body["token_type"], "Bearer");
    assert_eq!(r.body["expires_in"], 900);
    let token = r.body["access_token"].as_str().unwrap();
    assert!(!token.contains(&secret["lse_".len()..]));

    let jwks = call(&f.app, "GET", "/.well-known/jwks.json", None, None).await;
    assert_eq!(jwks.status, StatusCode::OK);
    let set: JwkSet = serde_json::from_value(jwks.body.clone()).unwrap();
    assert_eq!(set.keys.len(), 1);
    let jwk = &set.keys[0];
    assert_eq!(
        (jwk.kty.as_str(), jwk.alg.as_str(), jwk.use_.as_str()),
        ("AKP", "ML-DSA-44-Ed25519", "sig")
    );
    // Public half only: no private `priv` member.
    assert_eq!(
        keys(&jwks.body["keys"][0]),
        ["alg", "kid", "kty", "pub", "use"]
    );

    let header = ls_control_plane::agent_token::header(token).unwrap();
    assert_eq!(header.alg, "ML-DSA-44-Ed25519");
    assert_eq!(header.kid, jwk.kid);
    let claims = verify(token, &jwk.verifying_key().unwrap()).unwrap();
    assert_eq!(claims.sub, agent);
    assert_eq!(claims.org, f.a.org);
    assert_eq!(claims.aud, AUDIENCE);
    assert_eq!(claims.exp - claims.iat, 15 * 60);
    let now = OffsetDateTime::now_utc().unix_timestamp();
    assert!((claims.iat - now).abs() < 60);
    assert_eq!(
        keys(&payload(token)),
        ["aud", "exp", "iat", "jti", "org", "sub"]
    );
}

/// Scenario "expired or forged token" (verifier side): an expired token, a wrong audience and a
/// token signed by another key all fail verification against the served JWKS.
#[tokio::test]
async fn expired_wrong_audience_and_forged_tokens_fail_verification() {
    let f = Fixture::start().await;
    let (agent, secret) = f.agent(f.a.org, "ci").await;
    assert_eq!(mint(&f.app, &secret).await.status, StatusCode::OK);

    let jwks = call(&f.app, "GET", "/.well-known/jwks.json", None, None).await;
    let set: JwkSet = serde_json::from_value(jwks.body).unwrap();
    let key = set.keys[0].verifying_key().unwrap();
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let claims = |aud: &str, exp: i64| AgentClaims {
        sub: agent,
        org: f.a.org,
        aud: aud.to_owned(),
        iat: exp - 900,
        exp,
        jti: None,
        resource: None,
    };

    // Signed with the control plane's own key, but expired (beyond the 30 s leeway).
    let expired = signer().sign(&claims(AUDIENCE, now - 31 - 60)).unwrap();
    assert_eq!(verify(&expired, &key), Err(VerifyError::Expired));
    // The right key, the wrong audience.
    for aud in ["control-plane", "Gateway", ""] {
        let t = signer().sign(&claims(aud, now + 600)).unwrap();
        assert_eq!(verify(&t, &key), Err(VerifyError::WrongAudience), "{aud}");
    }
    // Another key with a valid-looking token.
    let forged = AgentTokenSigner::from_seed(Zeroizing::new([0x11; 32]))
        .unwrap()
        .sign(&claims(AUDIENCE, now + 600))
        .unwrap();
    assert_eq!(verify(&forged, &key), Err(VerifyError::BadSignature));
    // Unsigned (`alg: none`) and HMAC-signed tokens are refused (no algorithm negotiation).
    let unsigned = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims(AUDIENCE, now + 600)).unwrap())
    );
    assert!(verify(&unsigned, &key).is_err());
    let hmac = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &claims(AUDIENCE, now + 600),
        &jsonwebtoken::EncodingKey::from_secret(set.keys[0].pub_.as_bytes()).unwrap(),
    )
    .unwrap();
    assert!(verify(&hmac, &key).is_err());
    // A token that is still valid verifies.
    let ok = signer().sign(&claims(AUDIENCE, now + 600)).unwrap();
    assert_eq!(verify(&ok, &key).unwrap().sub, agent);
}

/// Wrong, malformed, swapped-org and deleted-agent secrets are all the same `401`, which never
/// echoes the request.
#[tokio::test]
async fn bad_enrollment_secrets_are_401() {
    let f = Fixture::start().await;
    let (agent, secret) = f.agent(f.a.org, "ci").await;
    let raw = URL_SAFE_NO_PAD.decode(&secret["lse_".len()..]).unwrap();
    let encode = |raw: &[u8]| format!("lse_{}", URL_SAFE_NO_PAD.encode(raw));

    let mut wrong = raw.clone();
    wrong[40] ^= 1;
    let mut other_org = raw.clone();
    other_org[..16].copy_from_slice(f.b.org.as_bytes());
    let mut other_agent = raw.clone();
    other_agent[16..32].copy_from_slice(Uuid::now_v7().as_bytes());
    for bad in [
        encode(&wrong),
        encode(&other_org),
        encode(&other_agent),
        "lse_".to_owned(),
        "not-a-secret".to_owned(),
        secret[..secret.len() - 1].to_owned(),
    ] {
        let r = mint(&f.app, &bad).await;
        assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthenticated");
        if bad.len() > "lse_".len() {
            assert!(!r.raw.contains(&bad), "{}", r.raw);
        }
    }
    // Shape errors are 400/415 and still never echo the value.
    let r = call(
        &f.app,
        "POST",
        "/v1/agent-tokens",
        None,
        Some(json!({ "enrollment_secret": secret, "agent_id": agent })),
    )
    .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "validation");
    assert!(!r.raw.contains(&secret));
    let r = call(
        &f.app,
        "POST",
        "/v1/agent-tokens",
        None,
        Some(json!({ "enrollment_secret": 7 })),
    )
    .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "validation");
    let req = Request::builder()
        .method("POST")
        .uri("/v1/agent-tokens")
        .header("content-type", "text/plain")
        .body(Body::from(secret.clone()))
        .unwrap();
    assert_problem(
        &send(&f.app, req).await,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "unsupported-media-type",
    );

    // Deleting the agent makes its secret worthless.
    assert_eq!(mint(&f.app, &secret).await.status, StatusCode::OK);
    let d = call(
        &f.app,
        "DELETE",
        &format!("/v1/agents/{agent}"),
        Some(f.a.org),
        None,
    )
    .await;
    assert_eq!(d.status, StatusCode::NO_CONTENT);
    assert_problem(
        &mint(&f.app, &secret).await,
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
    );
}

/// Without a signing key the token endpoint is `503` (before any database access; this pool
/// never connects) and the JWKS is empty.
#[tokio::test]
async fn without_a_signing_key_tokens_are_503_and_jwks_is_empty() {
    let app = app::build(state(common::unreachable_db(), false));
    let r = mint(&app, "lse_anything").await;
    assert_problem(&r, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    let jwks = call(&app, "GET", "/.well-known/jwks.json", None, None).await;
    assert_eq!(jwks.status, StatusCode::OK);
    assert_eq!(jwks.body, json!({ "keys": [] }));

    // Registration and grants need an org binding, like every /v1 resource.
    for (method, uri) in [
        ("POST", "/v1/agents".to_owned()),
        ("GET", "/v1/agents".to_owned()),
        ("GET", format!("/v1/agents/{}/grants", Uuid::now_v7())),
    ] {
        let r = call(&app, method, &uri, None, Some(json!({ "name": "x" }))).await;
        assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthenticated");
    }
}

/// A `delegate` grant carries an allow-list; `relay` refuses one, `delegate` requires one, and
/// the internal lookup returns it to the gateway.
#[tokio::test]
async fn delegate_grants_carry_a_scope() {
    let f = Fixture::start().await;
    let (agent, _) = f.agent(f.a.org, "ci").await;
    let scope = json!({
        "actions": ["s3:GetObject"],
        "resources": ["arn:aws:s3:::bucket/*"],
        "max_duration_secs": 900
    });
    for body in [
        json!({ "secret_id": f.a.secret, "mode": "delegate" }),
        json!({ "secret_id": f.a.secret, "mode": "relay", "scope": scope }),
        json!({ "secret_id": f.a.secret, "mode": "delegate",
                "scope": { "actions": [], "resources": ["*"] } }),
        json!({ "secret_id": f.a.secret, "mode": "delegate",
                "scope": { "actions": ["s3:GetObject"], "resources": ["x"], "extra": 1 } }),
    ] {
        let r = f.grant(f.a.org, agent, body).await;
        assert_problem(&r, StatusCode::BAD_REQUEST, "validation");
    }
    let r = f
        .grant(
            f.a.org,
            agent,
            json!({ "secret_id": f.a.secret, "mode": "delegate", "scope": scope }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    assert_eq!(r.body["mode"], "delegate");
    assert_eq!(r.body["scope"], scope);

    let lookup_uri = format!("/internal/v1/agents/{agent}/grants");
    let got = internal(&f.app, &lookup_uri, f.a.org, Some(SERVICE_TOKEN)).await;
    assert_eq!(got.body["items"][0]["mode"], "delegate");
    assert_eq!(got.body["items"][0]["scope"], scope);
}

/// Grants: create, list (with the secret name), validation, duplicates, revocation and
/// cascades; the internal lookup returns unexpired grants only and needs the service token.
#[tokio::test]
async fn grants_lifecycle_and_internal_lookup() {
    let f = Fixture::start().await;
    let (agent, _) = f.agent(f.a.org, "ci").await;
    let grants_uri = format!("/v1/agents/{agent}/grants");
    let lookup_uri = format!("/internal/v1/agents/{agent}/grants");

    // Validation.
    let past = (OffsetDateTime::now_utc() - time::Duration::minutes(1))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    for body in [
        json!({ "secret_id": f.a.secret, "expires_at": past }),
        json!({ "secret_id": f.a.secret, "mode": "inject" }),
        json!({ "secret_id": f.a.secret, "value": "x" }),
        json!({}),
    ] {
        let r = f.grant(f.a.org, agent, body).await;
        assert_problem(&r, StatusCode::BAD_REQUEST, "validation");
    }

    let future = (OffsetDateTime::now_utc() + time::Duration::hours(1))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let r = f
        .grant(
            f.a.org,
            agent,
            json!({ "secret_id": f.a.secret, "expires_at": future }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    assert_eq!(
        keys(&r.body),
        [
            "agent_id",
            "created_at",
            "expires_at",
            "id",
            "limits",
            "mode",
            "scope",
            "secret_id",
            "secret_name"
        ]
    );
    assert_eq!(r.body["mode"], "relay");
    assert!(r.body["scope"].is_null());
    assert_eq!(r.body["secret_name"], "UPSTREAM_KEY");
    let grant: Uuid = r.body["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(grant.get_version_num(), 7);

    // One grant per agent, secret and mode.
    let dup = f
        .grant(f.a.org, agent, json!({ "secret_id": f.a.secret }))
        .await;
    assert_problem(&dup, StatusCode::CONFLICT, "conflict");

    let listed = call(&f.app, "GET", &grants_uri, Some(f.a.org), None).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["items"][0]["id"], grant.to_string());

    // An expired grant (written directly: the API refuses a past expiry).
    let mut c = f.pg.admin().await;
    let second: Uuid = {
        let r = call(
            &f.app,
            "POST",
            f.a.secret_uri.rsplit_once('/').unwrap().0,
            Some(f.a.org),
            Some(json!({ "name": "OLD_KEY" })),
        )
        .await;
        r.body["id"].as_str().unwrap().parse().unwrap()
    };
    sql::query(
        "INSERT INTO agent_grants (org_id, agent_id, secret_id, expires_at)
         VALUES ($1, $2, $3, now() - interval '1 second')",
    )
    .bind(f.a.org)
    .bind(agent)
    .bind(second)
    .execute(&mut c)
    .await
    .unwrap();
    c.close().await.unwrap();

    // The internal lookup needs the service token.
    for token in [None, Some("test-only-gateway-service-token-0123456780")] {
        let r = internal(&f.app, &lookup_uri, f.a.org, token).await;
        assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    let r = internal(&f.app, &lookup_uri, f.a.org, Some(SERVICE_TOKEN)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(keys(&r.body), ["agent_id", "items"]);
    let items = r.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "expired grants are not served: {}", r.raw);
    assert_eq!(
        keys(&items[0]),
        [
            "agent_docs",
            "current_version",
            "environment_name",
            "expires_at",
            "grant_id",
            "limit_grants",
            "limits",
            "mode",
            "project_name",
            "scope",
            "secret_id",
            "secret_name",
            "secret_public_id"
        ]
    );
    // The key's project and environment, for `smith grants` (self-host trial 9).
    for name in ["project_name", "environment_name"] {
        assert!(
            items[0][name].as_str().is_some_and(|n| !n.is_empty()),
            "{name}: {}",
            r.raw
        );
    }
    assert!(
        items[0]["secret_public_id"]
            .as_str()
            .is_some_and(|p| p.starts_with("sec_")),
        "{}",
        r.raw
    );
    assert_eq!(items[0]["grant_id"], grant.to_string());
    assert_eq!(items[0]["secret_id"], f.a.secret.to_string());
    assert_eq!(items[0]["mode"], "relay");
    // No version saved yet: the gateway is told so, and an agent must save one first.
    assert!(items[0]["current_version"].is_null(), "{}", r.raw);
    // The console list still shows the expired grant.
    let listed = call(&f.app, "GET", &grants_uri, Some(f.a.org), None).await;
    assert_eq!(listed.body["items"].as_array().unwrap().len(), 2);

    // Revocation removes it from the lookup.
    let d = call(
        &f.app,
        "DELETE",
        &format!("{grants_uri}/{grant}"),
        Some(f.a.org),
        None,
    )
    .await;
    assert_eq!(d.status, StatusCode::NO_CONTENT);
    let r = internal(&f.app, &lookup_uri, f.a.org, Some(SERVICE_TOKEN)).await;
    assert_eq!(r.body["items"], json!([]));
    let d = call(
        &f.app,
        "DELETE",
        &format!("{grants_uri}/{grant}"),
        Some(f.a.org),
        None,
    )
    .await;
    assert_problem(&d, StatusCode::NOT_FOUND, "not-found");

    // Deleting the secret removes its grants; deleting the agent makes the lookup 404.
    assert_eq!(
        f.grant(f.a.org, agent, json!({ "secret_id": f.a.secret }))
            .await
            .status,
        StatusCode::CREATED
    );
    let d = call(&f.app, "DELETE", &f.a.secret_uri, Some(f.a.org), None).await;
    assert_eq!(d.status, StatusCode::NO_CONTENT, "{}", d.raw);
    let r = internal(&f.app, &lookup_uri, f.a.org, Some(SERVICE_TOKEN)).await;
    assert_eq!(r.body["items"], json!([]));
    let d = call(
        &f.app,
        "DELETE",
        &format!("/v1/agents/{agent}"),
        Some(f.a.org),
        None,
    )
    .await;
    assert_eq!(d.status, StatusCode::NO_CONTENT);
    let r = internal(&f.app, &lookup_uri, f.a.org, Some(SERVICE_TOKEN)).await;
    assert_problem(&r, StatusCode::NOT_FOUND, "not-found");
}

/// Scenario "cross-org isolation": org B sees none of org A's agents or grants through the API,
/// the internal lookup or the database, and cannot attach a grant across orgs.
#[tokio::test]
async fn cross_org_isolation() {
    let f = Fixture::start().await;
    let (agent_a, secret_a) = f.agent(f.a.org, "a-agent").await;
    let (agent_b, _) = f.agent(f.b.org, "b-agent").await;
    // Same agent name in another org is fine (names are unique per org).
    f.agent(f.b.org, "a-agent").await;
    let r = f
        .grant(f.a.org, agent_a, json!({ "secret_id": f.a.secret }))
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let grant_a: Uuid = r.body["id"].as_str().unwrap().parse().unwrap();

    // Lists.
    let listed = call(&f.app, "GET", "/v1/agents", Some(f.b.org), None).await;
    let ids: Vec<&str> = listed.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 2);
    assert!(!ids.contains(&agent_a.to_string().as_str()));

    // Reads and writes on A's agent from B are 404, the same as a missing agent.
    let missing = Uuid::now_v7();
    for id in [agent_a, missing] {
        for (method, uri, body) in [
            ("GET", format!("/v1/agents/{id}"), None),
            ("GET", format!("/v1/agents/{id}/grants"), None),
            (
                "POST",
                format!("/v1/agents/{id}/grants"),
                Some(json!({ "secret_id": f.b.secret })),
            ),
            ("POST", format!("/v1/agents/{id}/enrollment-secret"), None),
            ("DELETE", format!("/v1/agents/{id}/grants/{grant_a}"), None),
            ("DELETE", format!("/v1/agents/{id}"), None),
        ] {
            let r = call(&f.app, method, &uri, Some(f.b.org), body).await;
            assert_problem(&r, StatusCode::NOT_FOUND, "not-found");
        }
    }
    // B's agent cannot be granted A's secret.
    let r = f
        .grant(f.b.org, agent_b, json!({ "secret_id": f.a.secret }))
        .await;
    assert_problem(&r, StatusCode::NOT_FOUND, "not-found");
    // The gateway acting for B cannot read A's agent's grants.
    let r = internal(
        &f.app,
        &format!("/internal/v1/agents/{agent_a}/grants"),
        f.b.org,
        Some(SERVICE_TOKEN),
    )
    .await;
    assert_problem(&r, StatusCode::NOT_FOUND, "not-found");
    // A's enrollment secret with B's org swapped in is refused (covered in detail above), and
    // A's still works: nothing B did touched it.
    assert_eq!(mint(&f.app, &secret_a).await.status, StatusCode::OK);
    let r = call(
        &f.app,
        "GET",
        &format!("/v1/agents/{agent_a}/grants"),
        Some(f.a.org),
        None,
    )
    .await;
    assert_eq!(r.body["items"].as_array().unwrap().len(), 1);

    // Database level, as the app role bound to B: no rows of A's, and the composite foreign keys
    // refuse a grant that names A's agent or secret even with B's org id.
    let db = f.pg.app_db(PoolSettings::default());
    let (agents, grants) = db
        .with_org(f.b.org, move |c| {
            Box::pin(async move {
                let agents: Vec<Uuid> = sql::query_scalar("SELECT id FROM agents")
                    .fetch_all(&mut *c)
                    .await?;
                let grants: i64 = sql::query_scalar("SELECT count(*) FROM agent_grants")
                    .fetch_one(&mut *c)
                    .await?;
                Ok::<_, sql::Error>((agents, grants))
            })
        })
        .await
        .unwrap();
    assert_eq!(agents.len(), 2);
    assert!(!agents.contains(&agent_a));
    assert_eq!(grants, 0);
    let (org_b, secret_a_id) = (f.b.org, f.a.secret);
    for (agent, secret) in [(agent_a, f.b.secret), (agent_b, secret_a_id)] {
        let err = db
            .with_org(org_b, move |c| {
                Box::pin(async move {
                    sql::query(
                        "INSERT INTO agent_grants (org_id, agent_id, secret_id) VALUES ($1, $2, $3)",
                    )
                    .bind(org_b)
                    .bind(agent)
                    .bind(secret)
                    .execute(c)
                    .await
                })
            })
            .await
            .unwrap_err();
        let code = err.as_database_error().and_then(|d| d.code()).unwrap();
        assert_eq!(code, "23503", "foreign_key_violation");
    }
    // Writing a row for A while bound to B is refused by the policy.
    let org_a = f.a.org;
    let err = db
        .with_org(org_b, move |c| {
            Box::pin(async move {
                sql::query("INSERT INTO agents (org_id, name) VALUES ($1, 'x')")
                    .bind(org_a)
                    .execute(c)
                    .await
            })
        })
        .await
        .unwrap_err();
    let code = err.as_database_error().and_then(|d| d.code()).unwrap();
    assert_eq!(code, "42501", "row-level security violation");
    db.close().await;
}
