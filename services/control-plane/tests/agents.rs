//! S4 tasks 1.1-1.3: agents, grants, enrollment secrets, agent tokens, the JWKS and the
//! internal grants lookup. Tests without a database use a pool that never connects; the rest use
//! a throwaway `postgres:18` container (testcontainers; needs Docker). Each test starts its own.

mod common;

use common::http::{Reply, call, send};
use common::jwt::payload;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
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
use uuid::Uuid;
use zeroize::Zeroizing;

#[path = "agents/grants.rs"]
mod grants;
#[path = "agents/limits.rs"]
mod limits;
#[path = "agents/tokens.rs"]
mod tokens;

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
    let dump = f.pg.dump_text().await;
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
