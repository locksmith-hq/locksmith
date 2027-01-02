use super::testkit::StubJwks;
use super::*;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ls_agent_token::{AUDIENCE, AgentClaims, AgentTokenSigner};
use time::OffsetDateTime;
use zeroize::Zeroizing;

const ORG: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000a1);
const AGENT: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000a2);

fn signer(seed: u8) -> AgentTokenSigner {
    AgentTokenSigner::from_seed(Zeroizing::new([seed; 32])).unwrap()
}

fn claims(org: Uuid, aud: &str, exp_in: i64) -> AgentClaims {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    AgentClaims {
        sub: AGENT,
        org,
        aud: aud.to_owned(),
        iat: now,
        exp: now + exp_in,
        jti: None,
        resource: None,
    }
}

fn token(s: &AgentTokenSigner) -> String {
    s.mint(AGENT, ORG, OffsetDateTime::now_utc()).unwrap().token
}

fn auth(source: Arc<StubJwks>, settings: JwksSettings) -> AgentAuth {
    AgentAuth::new(ORG, source, settings)
}

fn bearer(value: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(header::AUTHORIZATION, value.parse().unwrap());
    h
}

#[tokio::test]
async fn valid_token_authenticates_case_insensitive_scheme() {
    let s = signer(1);
    let a = auth(
        Arc::new(StubJwks::with(vec![s.jwk().clone()])),
        JwksSettings::default(),
    );
    let t = token(&s);
    for scheme in ["Bearer", "bearer", "BEARER"] {
        let id = a
            .authenticate(&bearer(&format!("{scheme} {t}")))
            .await
            .unwrap();
        assert_eq!((id.agent_id, id.org_id), (AGENT, ORG));
        assert!(id.session.jti.is_some(), "a minted token carries its jti");
    }
    assert_eq!(
        a.authenticate(&HeaderMap::new()).await,
        Err(AuthError::Missing)
    );
    assert_eq!(
        a.authenticate(&bearer(&format!("Basic {t}"))).await,
        Err(AuthError::Missing)
    );
}

#[tokio::test]
async fn a_token_for_one_mcp_server_works_only_there() {
    let s = signer(1);
    let jwks = || Arc::new(StubJwks::with(vec![s.jwk().clone()]));
    let a = auth(jwks(), JwksSettings::default());
    let headers = |resource: &str| {
        let t = s
            .mint_for(AGENT, ORG, Some(resource.into()), OffsetDateTime::now_utc())
            .unwrap()
            .token;
        (bearer(&format!("Bearer {t}")), t)
    };
    let (tickets, token) = headers("/mcp/upstream/tickets");
    let (own, _) = headers("/mcp");
    let refused = Err(AuthError::WrongAudience);
    // The relay, Git, Postgres and every other route that is not an MCP server.
    assert_eq!(a.authenticate(&tickets).await, refused);
    assert_eq!(a.authenticate(&own).await, refused);
    assert_eq!(a.verify(&token).await, refused);
    for (headers, path, works) in [
        (&tickets, "/mcp", false),
        (&tickets, "/mcp/upstream/ticket", false),
        (&tickets, "/mcp/upstream/tickets2", false),
        (&tickets, "/mcp/upstream/tickets", true),
        (&tickets, "/mcp/upstream/tickets/", true),
        (&own, "/mcp/upstream/tickets", false),
        (&own, "/mcp", true),
    ] {
        let r = a.authenticate_mcp(headers, path).await;
        assert_eq!(r.is_ok(), works, "{path}: {r:?}");
    }
    // The shared gateway still finds the workspace the token belongs to.
    let routing = AgentAuth::any_org(jwks(), JwksSettings::default());
    assert_eq!(routing.verify(&token).await.unwrap().org_id, ORG);
}

#[tokio::test]
async fn forged_expired_wrong_audience_and_wrong_org_are_refused() {
    let s = signer(1);
    let a = auth(
        Arc::new(StubJwks::with(vec![s.jwk().clone()])),
        JwksSettings::default(),
    );
    // Signed by a key the JWKS does not publish.
    let other = signer(2);
    assert_eq!(a.verify(&token(&other)).await, Err(AuthError::UnknownKey));
    // Trusted kid, payload swapped (claims of another org): signature no longer matches.
    let good = token(&s);
    let parts: Vec<&str> = good.split('.').collect();
    let forged_payload =
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims(ORG, AUDIENCE, 600)).unwrap());
    let tampered = format!("{}.{}.{}", parts[0], forged_payload, parts[2]);
    assert_eq!(a.verify(&tampered).await, Err(AuthError::BadSignature));
    // `alg: none`, HS256 and plain EdDSA (a downgrade) are refused before any key lookup:
    // only `ML-DSA-44-Ed25519` is accepted.
    for (alg, want) in [
        ("none", AuthError::BadSignature),
        ("HS256", AuthError::BadSignature),
        ("EdDSA", AuthError::BadSignature),
    ] {
        let h = URL_SAFE_NO_PAD.encode(format!(
            r#"{{"alg":"{alg}","typ":"JWT","kid":"{}"}}"#,
            s.jwk().kid
        ));
        let t = format!("{h}.{}.{}", parts[1], parts[2]);
        assert_eq!(a.verify(&t).await.err(), Some(want), "{alg}");
    }
    assert_eq!(
        a.verify(&s.sign(&claims(ORG, AUDIENCE, -120)).unwrap())
            .await,
        Err(AuthError::Expired)
    );
    assert_eq!(
        a.verify(&s.sign(&claims(ORG, "control-plane", 600)).unwrap())
            .await,
        Err(AuthError::WrongAudience)
    );
    assert_eq!(
        a.verify(&s.sign(&claims(Uuid::now_v7(), AUDIENCE, 600)).unwrap())
            .await,
        Err(AuthError::WrongOrg)
    );
    assert_eq!(a.verify("not-a-jwt").await, Err(AuthError::Malformed));
    assert_eq!(
        a.verify(&"a".repeat(MAX_TOKEN_BYTES + 1)).await,
        Err(AuthError::Malformed)
    );
    assert!(a.verify(&good).await.is_ok());
}

#[tokio::test]
async fn rotation_by_kid_keeps_the_old_key_for_the_overlap_window() {
    let (old, new) = (signer(1), signer(2));
    let src = Arc::new(StubJwks::with(vec![old.jwk().clone()]));
    let a = auth(
        src.clone(),
        JwksSettings {
            min_refetch_interval: Duration::ZERO,
            ..JwksSettings::default()
        },
    );
    let old_token = token(&old);
    assert!(a.verify(&old_token).await.is_ok());
    assert_eq!(src.fetches(), 1);

    // The control plane rotates: only the new key is published.
    src.replace(Some(vec![new.jwk().clone()]));
    // A token with the new kid triggers a refetch and verifies.
    assert!(a.verify(&token(&new)).await.is_ok());
    assert_eq!(src.fetches(), 2);
    // Tokens minted before the rotation still verify inside the overlap window, from cache.
    assert!(a.verify(&old_token).await.is_ok());
    assert_eq!(src.fetches(), 2, "known kid needs no fetch");
}

#[tokio::test]
async fn retired_key_is_refused_after_the_overlap_window() {
    let (old, new) = (signer(1), signer(2));
    let src = Arc::new(StubJwks::with(vec![old.jwk().clone()]));
    let a = auth(
        src.clone(),
        JwksSettings {
            min_refetch_interval: Duration::ZERO,
            retain_retired: Duration::ZERO,
            ..JwksSettings::default()
        },
    );
    let old_token = token(&old);
    assert!(a.verify(&old_token).await.is_ok());
    src.replace(Some(vec![new.jwk().clone()]));
    assert!(a.verify(&token(&new)).await.is_ok());
    assert_eq!(a.verify(&old_token).await, Err(AuthError::UnknownKey));
}

#[tokio::test]
async fn unknown_kid_refetches_at_most_once_per_interval() {
    let s = signer(1);
    let src = Arc::new(StubJwks::with(vec![s.jwk().clone()]));
    let a = auth(src.clone(), JwksSettings::default());
    assert!(a.verify(&token(&s)).await.is_ok());
    assert_eq!(src.fetches(), 1);
    // A flood of tokens with unknown kids: no further fetch inside the interval.
    for seed in 2..12 {
        assert_eq!(
            a.verify(&token(&signer(seed))).await,
            Err(AuthError::UnknownKey)
        );
    }
    assert_eq!(src.fetches(), 1);
}

#[tokio::test]
async fn concurrent_misses_share_one_fetch() {
    let s = signer(1);
    let src = Arc::new(StubJwks::with(vec![s.jwk().clone()]));
    let a = Arc::new(auth(src.clone(), JwksSettings::default()));
    let t = token(&s);
    let tasks: Vec<_> = (0..16)
        .map(|_| {
            let (a, t) = (a.clone(), t.clone());
            tokio::spawn(async move { a.verify(&t).await })
        })
        .collect();
    for task in tasks {
        assert!(task.await.unwrap().is_ok());
    }
    assert_eq!(src.fetches(), 1);
}

#[tokio::test]
async fn failed_refresh_keeps_cached_keys_and_no_keys_means_refused() {
    let s = signer(1);
    let src = Arc::new(StubJwks::with(vec![s.jwk().clone()]));
    let a = auth(
        src.clone(),
        JwksSettings {
            refresh_after: Duration::ZERO,
            min_refetch_interval: Duration::ZERO,
            ..JwksSettings::default()
        },
    );
    let t = token(&s);
    assert!(a.verify(&t).await.is_ok());
    src.replace(None);
    assert!(
        a.verify(&t).await.is_ok(),
        "stale but cached key still used"
    );
    assert!(src.fetches() >= 2, "a refresh was attempted");

    let empty = auth(Arc::new(StubJwks::default()), JwksSettings::default());
    assert_eq!(empty.verify(&t).await, Err(AuthError::AccessUnavailable));
}

#[tokio::test]
async fn a_gateway_that_starts_first_takes_tokens_as_soon_as_the_keys_can_be_read() {
    let s = signer(1);
    let src = Arc::new(StubJwks::default());
    let a = auth(src.clone(), JwksSettings::default());
    let start = Instant::now();
    // A good token is not a bad one while the keys are missing, and a flood of calls is not a flood of fetches.
    for _ in 0..20 {
        assert_eq!(
            a.verify(&token(&s)).await,
            Err(AuthError::AccessUnavailable)
        );
    }
    let most = 1 + start.elapsed().as_millis() / RETRY_WITHOUT_KEYS.as_millis();
    assert!((src.fetches() as u128) <= most, "{} fetches", src.fetches());
    src.replace(Some(vec![s.jwk().clone()]));
    tokio::time::sleep(RETRY_WITHOUT_KEYS).await;
    assert!(a.verify(&token(&s)).await.is_ok());
    // With a set read, a key that is not in it is refused for good.
    assert_eq!(
        a.verify(&token(&signer(2))).await,
        Err(AuthError::UnknownKey)
    );
}

#[tokio::test]
async fn a_new_key_that_could_not_be_fetched_is_not_called_unknown() {
    let (old, new) = (signer(1), signer(2));
    let src = Arc::new(StubJwks::with(vec![old.jwk().clone()]));
    let a = auth(
        src.clone(),
        JwksSettings {
            min_refetch_interval: Duration::ZERO,
            ..JwksSettings::default()
        },
    );
    assert!(a.verify(&token(&old)).await.is_ok());
    src.replace(None);
    assert_eq!(
        a.verify(&token(&new)).await,
        Err(AuthError::AccessUnavailable)
    );
    assert!(a.verify(&token(&old)).await.is_ok());
    src.replace(Some(vec![new.jwk().clone()]));
    assert!(a.verify(&token(&new)).await.is_ok());
}

#[tokio::test]
async fn http_jwks_reads_the_control_plane_endpoint() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let cp = MockServer::start().await;
    let s = signer(1);
    Mock::given(method("GET"))
        .and(path("/.well-known/jwks.json"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "keys": [s.jwk()] })),
        )
        .mount(&cp)
        .await;
    let src = HttpJwks::new(&cp.uri().parse().unwrap()).unwrap();
    assert_eq!(src.fetch().await.unwrap(), vec![s.jwk().clone()]);
    let a = AgentAuth::new(ORG, Arc::new(src), JwksSettings::default());
    assert!(a.verify(&token(&s)).await.is_ok());

    let down = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&down)
        .await;
    let src = HttpJwks::new(&down.uri().parse().unwrap()).unwrap();
    assert_eq!(src.fetch().await, Err(JwksError));

    // Valid JWKS JSON padded past the cap is refused; the same body at the cap parses.
    let padded = |len: usize| {
        let head = r#"{"keys":[],"pad":""#;
        let tail = r#""}"#;
        format!("{head}{}{tail}", "a".repeat(len - head.len() - tail.len()))
    };
    let big = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/over/.well-known/jwks.json"))
        .respond_with(ResponseTemplate::new(200).set_body_string(padded(MAX_JWKS_RESPONSE + 1)))
        .mount(&big)
        .await;
    Mock::given(method("GET"))
        .and(path("/at/.well-known/jwks.json"))
        .respond_with(ResponseTemplate::new(200).set_body_string(padded(MAX_JWKS_RESPONSE)))
        .mount(&big)
        .await;
    let over = HttpJwks::new(&format!("{}/over/", big.uri()).parse().unwrap()).unwrap();
    assert_eq!(over.fetch().await, Err(JwksError));
    let at = HttpJwks::new(&format!("{}/at/", big.uri()).parse().unwrap()).unwrap();
    assert_eq!(at.fetch().await, Ok(vec![]));
}

#[test]
fn jwks_parsing_skips_foreign_keys() {
    let s = signer(1);
    let body = serde_json::json!({ "keys": [
        { "kty": "RSA", "n": "abc", "e": "AQAB", "kid": "rsa" },
        s.jwk(),
    ]});
    let keys = parse_jwks(body.to_string().as_bytes()).unwrap();
    assert_eq!(keys, vec![s.jwk().clone()]);
    assert_eq!(parse_jwks(b"{}"), Err(JwksError));
}

#[test]
fn merge_ignores_unusable_keys_and_bounds_the_cache() {
    let mut state = KeyState::default();
    let now = Instant::now();
    let mut bad = signer(1).jwk().clone();
    bad.alg = "RS256".to_owned();
    state.merge(vec![bad], now, Duration::from_secs(60));
    assert!(state.keys.is_empty());
    for seed in 0..(MAX_KEYS as u8 + 8) {
        state.merge(
            vec![signer(seed).jwk().clone()],
            now,
            Duration::from_secs(60),
        );
    }
    assert_eq!(state.keys.len(), MAX_KEYS);
    let newest = signer(MAX_KEYS as u8 + 7).jwk().kid.clone();
    assert!(
        state
            .lookup(&newest, now, Duration::from_secs(60))
            .is_some()
    );
}

/// T8: a verified token is still refused while the org is paused or its session revoked,
/// and while that state cannot be read.
#[tokio::test]
async fn paused_or_revoked_tokens_are_refused_after_verification() {
    use crate::agent_access::testkit::StubAccess;
    use crate::agent_access::{AccessCheck, AccessState};
    use std::sync::atomic::Ordering;

    let s = signer(1);
    let src = Arc::new(StubAccess::default());
    let a = auth(
        Arc::new(StubJwks::with(vec![s.jwk().clone()])),
        JwksSettings::default(),
    )
    .with_access(AccessCheck::new(src.clone(), Duration::ZERO));
    let t = token(&s);
    let id = a.verify(&t).await.unwrap();
    let jti = id.session.jti.unwrap();

    src.set(AccessState {
        paused: false,
        revoked: [jti].into(),
        revoked_before: None,
        blocked: Default::default(),
        removed: Default::default(),
        suspended: Default::default(),
        agents_held: false,
        relay_held: false,
    });
    assert_eq!(a.verify(&t).await, Err(AuthError::Revoked));
    assert!(
        a.verify(&token(&s)).await.is_ok(),
        "a new token still works"
    );

    src.set(AccessState {
        paused: true,
        revoked: Default::default(),
        revoked_before: None,
        blocked: Default::default(),
        removed: Default::default(),
        suspended: Default::default(),
        agents_held: false,
        relay_held: false,
    });
    assert_eq!(a.verify(&token(&s)).await, Err(AuthError::Paused));
    assert_eq!(
        a.check_access(Uuid::nil(), None).await,
        Err(AuthError::Paused)
    );

    src.fail.store(true, Ordering::SeqCst);
    assert_eq!(a.verify(&t).await, Err(AuthError::AccessUnavailable));

    src.fail.store(false, Ordering::SeqCst);
    src.set(AccessState::default());
    assert!(a.verify(&t).await.is_ok(), "resume restores the same token");

    // A reached quota stops only the relay: the token still verifies (MCP, grants, the
    // Postgres listener keep working), and only a relay is refused.
    src.set(AccessState {
        relay_held: true,
        ..AccessState::default()
    });
    assert!(a.verify(&t).await.is_ok(), "a quota leaves sign-in working");
    assert_eq!(a.check_access(Uuid::nil(), None).await, Ok(()));
    assert_eq!(a.check_relay().await, Err(AuthError::Held));

    // A suspension stops every agent request.
    src.set(AccessState {
        agents_held: true,
        ..AccessState::default()
    });
    assert_eq!(a.verify(&t).await, Err(AuthError::Held));
    src.set(AccessState::default());
    assert_eq!(
        a.check_relay().await,
        Ok(()),
        "lifting the hold restores the relay"
    );
}

/// A blocked agent is refused by `verify`, but the MCP endpoint's check lets it in, marked
/// blocked, so it keeps its connection and sign-in; when the block ends it is not marked.
#[tokio::test]
async fn the_mcp_check_admits_a_blocked_agent_marked_blocked() {
    use crate::agent_access::testkit::StubAccess;
    use crate::agent_access::{AccessCheck, AccessState};

    let s = signer(1);
    let src = Arc::new(StubAccess::default());
    let a = auth(
        Arc::new(StubJwks::with(vec![s.jwk().clone()])),
        JwksSettings::default(),
    )
    .with_access(AccessCheck::new(src.clone(), Duration::ZERO));
    let t = token(&s);
    let agent = a.verify(&t).await.unwrap().agent_id;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {t}").parse().unwrap(),
    );

    src.set(AccessState {
        paused: false,
        revoked: Default::default(),
        revoked_before: None,
        blocked: [agent].into(),
        removed: Default::default(),
        suspended: Default::default(),
        agents_held: false,
        relay_held: false,
    });
    assert_eq!(a.verify(&t).await, Err(AuthError::Blocked));
    let (id, blocked) = a.authenticate_mcp(&headers, "/mcp").await.unwrap();
    assert_eq!((id.agent_id, blocked), (agent, Some(Block::Admin)));

    // Paused still wins over blocked: the MCP check refuses it.
    src.set(AccessState {
        paused: true,
        revoked: Default::default(),
        revoked_before: None,
        blocked: [agent].into(),
        removed: Default::default(),
        suspended: Default::default(),
        agents_held: false,
        relay_held: false,
    });
    assert_eq!(
        a.authenticate_mcp(&headers, "/mcp").await.map(|(_, b)| b),
        Err(AuthError::Paused)
    );

    // An agent whose person left the workspace is told so, on the relay and over MCP.
    src.set(AccessState {
        blocked: [agent].into(),
        removed: [agent].into(),
        ..AccessState::default()
    });
    assert_eq!(a.verify(&t).await, Err(AuthError::Removed));
    assert_eq!(
        a.authenticate_mcp(&headers, "/mcp").await.map(|(_, b)| b),
        Ok(Some(Block::Removed))
    );
    src.set(AccessState {
        blocked: [agent].into(),
        suspended: [agent].into(),
        ..AccessState::default()
    });
    assert_eq!(a.verify(&t).await, Err(AuthError::Suspended));
    assert_eq!(
        a.authenticate_mcp(&headers, "/mcp").await.map(|(_, b)| b),
        Ok(Some(Block::Suspended))
    );

    src.set(AccessState::default());
    assert_eq!(
        a.authenticate_mcp(&headers, "/mcp").await.map(|(_, b)| b),
        Ok(None)
    );
}

/// T8: a token refused because the org is paused is recorded under the token's agent.
#[tokio::test]
async fn a_paused_refusal_is_recorded_for_the_tokens_agent() {
    use crate::agent_access::testkit::{StubAccess, StubRefusals};
    use crate::agent_access::{AccessCheck, AccessState, Refusal};

    let s = signer(1);
    let src = Arc::new(StubAccess::default());
    let sink = Arc::new(StubRefusals::default());
    let a = auth(
        Arc::new(StubJwks::with(vec![s.jwk().clone()])),
        JwksSettings::default(),
    )
    .with_access(AccessCheck::new(src.clone(), Duration::ZERO).with_refusals(sink.clone()));
    let agent = a.verify(&token(&s)).await.unwrap().agent_id;
    src.set(AccessState {
        paused: true,
        revoked: Default::default(),
        revoked_before: None,
        blocked: Default::default(),
        removed: Default::default(),
        suspended: Default::default(),
        agents_held: false,
        relay_held: false,
    });
    assert_eq!(a.verify(&token(&s)).await, Err(AuthError::Paused));
    for _ in 0..100 {
        if !sink.recorded.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        *sink.recorded.lock().unwrap(),
        vec![(agent, Refusal::Paused)]
    );
}
