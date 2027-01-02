//! Where the secret is placed: headers, basic, query and OAuth.

use super::*;

#[tokio::test]
async fn upstream_receives_the_secret_caller_does_not() {
    let h = harness(Setup::default()).await;
    Mock::given(method("POST"))
        .and(path("/v1/charge"))
        .and(has_header("authorization", injected().as_str()))
        .and(has_header("x-caller", "kept"))
        .respond_with(
            ResponseTemplate::new(201)
                .insert_header("x-upstream", "yes")
                .set_body_string("{\"ok\":true}"),
        )
        .expect(1)
        .mount(&h.upstream)
        .await;
    let (status, raw) = h
        .call(
            Some(h.token.as_str()),
            serde_json::json!({
                "secret_id": SECRET, "version": 1, "method": "POST",
                "url": format!("{}/v1/charge?amount=5#frag", h.origin()),
                "headers": [["x-caller", "kept"], ["Authorization", "Bearer caller-forged"]],
                "body": "{\"amount\":5}",
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let env = envelope(&raw);
    assert_eq!(env.status, 201);
    assert_eq!(env.body.as_deref(), Some("{\"ok\":true}"));
    assert!(
        env.headers
            .iter()
            .any(|(n, v)| n == "x-upstream" && v == "yes")
    );
    assert_clean("caller response", &raw);
    // `relay.attempt` then `relay.outcome` naming it: ids, method, host and port, the
    // upstream status; no path, query, header or body.
    let ev = h.audit.stored();
    assert_eq!(ev.len(), 2);
    let port = Some(h.upstream.address().port());
    let host = Some("upstream.test".to_owned());
    let (attempt_id, attempt) = &ev[0];
    assert_eq!(
        attempt,
        &RelayEvent {
            kind: EventKind::Attempt,
            agent_id: AGENT,
            secret_id: SECRET,
            version: 1,
            method: Some(Method::Post),
            host: host.clone(),
            port,
            status: None,
            attempt_id: None,
            issued: None,
            session: attempt.session,
            internal: false,
            refused_by: None,
            approval_id: None,
        }
    );
    assert_eq!(
        ev[1].1,
        RelayEvent {
            kind: EventKind::Outcome(Outcome::Ok),
            status: Some(201),
            attempt_id: Some(*attempt_id),
            ..attempt.clone()
        }
    );
    h.assert_audit_clean();
    // DNS was answered by the stub (the pinned path), once.
    assert_eq!(
        h.resolver.lookups.lock().unwrap().as_slice(),
        ["upstream.test"]
    );
}

fn basic_with_user_secret(origin: String, _: String) -> Binding {
    Binding {
        secret_id: SECRET,
        origin,
        auth: crate::http_auth::AuthType::Basic,
        username: Some(crate::http_auth::Slot {
            value: None,
            secret_id: Some(USER),
            field: None,
        }),
        allow_private_hosts: true,
        ..Binding::default()
    }
}

/// SB-1: two secrets saved apart (`JIRA_USER`, `JIRA_TOKEN`) become one Basic header; the
/// agent may name either; an echo of the composed header is redacted.
#[tokio::test]
async fn basic_auth_combines_two_secrets() {
    let h = harness(Setup {
        secret_binding: Some(basic_with_user_secret),
        ..Setup::default()
    })
    .await;
    h.grants.set(
        AGENT,
        vec![
            grant(SECRET, "JIRA_TOKEN", None),
            grant(USER, "JIRA_USER", None),
        ],
    );
    let expected = String::from_utf8(crate::http_auth::basic(USER_VALUE, VALUE).to_vec()).unwrap();
    Mock::given(method("GET"))
        .and(path("/rest/api/3/myself"))
        .and(has_header("authorization", expected.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!("echo {expected}")))
        .expect(2)
        .mount(&h.upstream)
        .await;
    for named in [SECRET, USER] {
        let (status, raw) = h
            .call(
                Some(h.token.as_str()),
                serde_json::json!({
                    "secret_id": named, "version": 1, "method": "GET",
                    "url": format!("{}/rest/api/3/myself", h.origin()),
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{named}");
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("echo Basic [REDACTED:SECRET]"), "{text}");
        assert!(
            !text.contains(&expected[6..]),
            "the composed header is redacted"
        );
        assert_clean("caller response", &raw);
    }
}

/// SB-2: a grant on the token alone is not enough when the binding also uses `JIRA_USER`.
#[tokio::test]
async fn every_secret_of_a_binding_needs_a_grant() {
    let h = harness(Setup {
        secret_binding: Some(basic_with_user_secret),
        ..Setup::default()
    })
    .await;
    h.grants.set(AGENT, vec![grant(SECRET, "JIRA_TOKEN", None)]);
    let (status, raw) = h
        .call(
            Some(h.token.as_str()),
            serde_json::json!({
                "secret_id": SECRET, "version": 1, "method": "GET",
                "url": format!("{}/x", h.origin()),
            }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&raw).contains("no_grant"));
    assert_eq!(
        h.upstream
            .received_requests()
            .await
            .unwrap_or_default()
            .len(),
        0
    );
}

fn query_key(origin: String, _: String) -> Binding {
    Binding {
        secret_id: SECRET,
        origin,
        auth: crate::http_auth::AuthType::Query,
        param: Some("api_key".to_owned()),
        allow_private_hosts: true,
        ..Binding::default()
    }
}

/// SB-5: the key goes in a query parameter, replacing one the caller forged.
#[tokio::test]
async fn query_auth_puts_the_key_in_the_url() {
    let h = harness(Setup {
        secret_binding: Some(query_key),
        ..Setup::default()
    })
    .await;
    Mock::given(method("GET"))
        .and(path("/v1/geo"))
        .and(wiremock::matchers::query_param(
            "api_key",
            std::str::from_utf8(VALUE).unwrap(),
        ))
        .and(wiremock::matchers::query_param("q", "tel aviv"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .expect(1)
        .mount(&h.upstream)
        .await;
    let (status, raw) = h
        .call(
            Some(h.token.as_str()),
            serde_json::json!({
                "secret_id": SECRET, "version": 1, "method": "GET",
                "url": format!("{}/v1/geo?q=tel+aviv&api_key=forged", h.origin()),
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_clean("caller response", &raw);
    let got = h.upstream.received_requests().await.unwrap();
    assert!(got[0].url.query().unwrap().matches("api_key=").count() == 1);
}

fn oauth_client(origin: String, token_origin: String) -> Binding {
    Binding {
        secret_id: SECRET,
        origin,
        auth: crate::http_auth::AuthType::OauthClient,
        client_id: Some(crate::http_auth::Slot {
            value: Some("client-123".to_owned()),
            secret_id: None,
            field: None,
        }),
        token_url: Some(format!("{token_origin}/oauth/token")),
        scope: Some("read:all".to_owned()),
        allow_private_hosts: true,
        ..Binding::default()
    }
}

/// SB-5: client credentials get a token once; calls carry it as Bearer; the token and the
/// client secret never reach the caller.
#[tokio::test]
async fn oauth_client_gets_a_token_and_reuses_it() {
    let h = harness(Setup {
        secret_binding: Some(oauth_client),
        ..Setup::default()
    })
    .await;
    let client_auth =
        String::from_utf8(crate::http_auth::basic(b"client-123", VALUE).to_vec()).unwrap();
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(has_header("authorization", client_auth.as_str()))
        .and(body_string_contains("grant_type=client_credentials"))
        .and(body_string_contains("scope=read%3Aall"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "tok-from-oauth-server-123", "token_type": "Bearer", "expires_in": 3600
        })))
        .expect(1)
        .mount(&h.upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/items"))
        .and(has_header(
            "authorization",
            "Bearer tok-from-oauth-server-123",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_string("token tok-from-oauth-server-123"))
        .expect(2)
        .mount(&h.upstream)
        .await;
    for _ in 0..2 {
        let (status, raw) = h
            .call(
                Some(h.token.as_str()),
                serde_json::json!({
                    "secret_id": SECRET, "version": 1, "method": "GET",
                    "url": format!("{}/v1/items", h.origin()),
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&raw);
        assert!(
            !text.contains("tok-from-oauth-server-123"),
            "the token is redacted"
        );
        assert_clean("caller response", &raw);
    }
}

/// A token endpoint that refuses the client: the call fails closed, nothing is relayed.
#[tokio::test]
async fn oauth_token_refused_fails_closed() {
    let h = harness(Setup {
        secret_binding: Some(oauth_client),
        ..Setup::default()
    })
    .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(401).set_body_string("{\"error\":\"invalid_client\"}"))
        .mount(&h.upstream)
        .await;
    let (status, raw) = h
        .call(
            Some(h.token.as_str()),
            serde_json::json!({
                "secret_id": SECRET, "version": 1, "method": "GET",
                "url": format!("{}/v1/items", h.origin()),
            }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(String::from_utf8_lossy(&raw).contains("token_unavailable"));
    let got = h.upstream.received_requests().await.unwrap();
    assert!(got.iter().all(|r| r.url.path() == "/oauth/token"));
}
