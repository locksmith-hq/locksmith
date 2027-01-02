//! Agent tokens, from the exchange to their end.

use super::*;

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
