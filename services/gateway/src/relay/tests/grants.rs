//! Grants, limits and approvals decide before anything is decrypted.

use super::*;

/// Spec "Disallowed host": 403, no upstream call, no material fetch, no KMS decrypt.
#[tokio::test]
async fn disallowed_host_makes_no_decrypt_call() {
    let h = harness(Setup::default()).await;
    let port = h.upstream.address().port();
    for url in [
        format!("http://evil.test:{port}/x"),
        format!("https://upstream.test:{port}/x"),
        format!("http://upstream.test:{}/x", port.wrapping_add(1)),
        format!("http://user:pw@upstream.test:{port}/x"),
        format!("http://127.0.0.1:{port}/x"),
    ] {
        let (status, raw) = h.relay_get(SECRET, &url).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{url}");
        assert!(String::from_utf8_lossy(&raw).contains("\"denied\""));
    }
    // No binding at all for this secret.
    let (status, _) = h.relay_get(UNBOUND, &format!("{}/x", h.origin())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Bound, but the host resolves to loopback without allow_private_hosts.
    let (status, raw) = h
        .relay_get(INTERNAL, &format!("http://internal.test:{port}/x"))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&raw).contains("denied_address"));

    assert_eq!(h.kms_calls().await, 0, "no KMS decrypt call");
    assert_eq!(Harness::hits(&h.cp).await, 0, "no material fetch");
    assert_eq!(Harness::hits(&h.upstream).await, 0, "no upstream call");
    let outcomes = h.outcomes();
    assert_eq!(outcomes.len(), 7, "every refused call is audited");
    assert_eq!(outcomes.iter().filter(|o| **o == "denied").count(), 6);
    assert_eq!(outcomes.last(), Some(&"denied_address"));
    let ev = h.audit.events();
    assert_eq!(ev.len(), 7, "a `relay.denied` event each, no attempt");
    assert!(ev.iter().all(|e| matches!(e.kind, EventKind::Denied(_))
        && e.status.is_none()
        && e.refused_by.is_none()));
    assert!(ev.iter().all(|e| e.agent_id == AGENT));
    // A host the binding did not match is caller input and is not recorded; the binding's
    // own host (refused by the address guard) is.
    assert!(ev[..6].iter().all(|e| e.host.is_none() && e.port.is_none()));
    assert_eq!(ev[6].host.as_deref(), Some("internal.test"));
    h.assert_audit_clean();
}

/// Spec "Redirect to another host": not followed, credential not resent.
#[tokio::test]
async fn redirect_is_not_followed() {
    let h = harness(Setup::default()).await;
    let elsewhere = MockServer::start().await;
    for code in [301, 302, 303, 307, 308] {
        Mock::given(method("GET"))
            .and(path(format!("/moved/{code}")))
            .respond_with(
                ResponseTemplate::new(code)
                    .insert_header("location", format!("{}/stolen", elsewhere.uri()).as_str()),
            )
            .mount(&h.upstream)
            .await;
        let (status, raw) = h
            .relay_get(SECRET, &format!("{}/moved/{code}", h.origin()))
            .await;
        assert_eq!(status, StatusCode::OK);
        let env = envelope(&raw);
        assert_eq!(
            env.status, code,
            "redirect status handed back, not followed"
        );
        assert_clean("redirect response", &raw);
    }
    assert_eq!(
        Harness::hits(&elsewhere).await,
        0,
        "redirect target never contacted"
    );
    assert_eq!(
        Harness::hits(&h.upstream).await,
        5,
        "one upstream call each"
    );
}

/// T8: a paused org is the one refusal that names its reason (`403 agents_paused`, for
/// `smith doctor`); a revoked session and every other token failure stay a bare `401`. State that could not be
/// read says nothing about the token: `503`, to retry.
#[tokio::test]
async fn paused_is_named_and_other_refusals_are_not() {
    use crate::auth::AuthError;
    let body = |r: Response| async move {
        let status = r.status();
        let b = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
        (status, String::from_utf8(b.to_vec()).unwrap())
    };
    let (status, text) = body(auth_refused(AuthError::Paused, "r")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(text.contains("\"agents_paused\""));
    let (status, text) = body(auth_refused(AuthError::Held, "r")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(text.contains("\"workspace_held\""));
    let r = auth_refused(AuthError::AccessUnavailable, "r");
    assert_eq!(r.headers()["retry-after"], "5");
    let (status, text) = body(r).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(text.contains("\"unavailable\""), "{text}");
    for e in [AuthError::Revoked, AuthError::Expired] {
        let (status, text) = body(auth_refused(e, "r")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(text.contains("\"unauthenticated\""), "{text}");
    }
}

/// Spec "Caller authentication" / "Expired or forged token": `401`, no fetch, unwrap or
/// upstream call; nothing to audit.
#[tokio::test]
async fn unauthenticated_caller_is_refused_first() {
    let h = harness(Setup::default()).await;
    let body = serde_json::json!({
        "secret_id": SECRET, "version": 1, "method": "GET", "url": format!("{}/x", h.origin())
    });
    let other = AgentTokenSigner::from_seed(zeroize::Zeroizing::new([8u8; 32])).unwrap();
    let parts: Vec<&str> = h.token.split('.').collect();
    let tampered = format!(
        "{}.{}.{}",
        parts[0],
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&agent_claims(ORG, AUDIENCE, 3600)).unwrap()),
        parts[2]
    );
    let refused = [
        ("none", None),
        ("garbage", Some("wrong".to_owned())),
        ("truncated", Some(h.token[..h.token.len() - 1].to_owned())),
        (
            "forged (unknown key)",
            Some(other.sign(&agent_claims(ORG, AUDIENCE, 600)).unwrap()),
        ),
        ("forged (tampered payload)", Some(tampered)),
        (
            "expired",
            Some(h.signer.sign(&agent_claims(ORG, AUDIENCE, -120)).unwrap()),
        ),
        (
            "wrong audience",
            Some(
                h.signer
                    .sign(&agent_claims(ORG, "control-plane", 600))
                    .unwrap(),
            ),
        ),
        (
            "other org",
            Some(
                h.signer
                    .sign(&agent_claims(Uuid::now_v7(), AUDIENCE, 600))
                    .unwrap(),
            ),
        ),
    ];
    for (name, token) in &refused {
        let (status, raw) = h.call(token.as_deref(), body.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}");
        assert!(
            String::from_utf8_lossy(&raw).contains("\"unauthenticated\""),
            "{name}"
        );
    }
    // Lower-case scheme is the same credential (one shared bearer parser).
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::post("/v1/relay")
                .header("authorization", format!("bearer {}", h.token))
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "authenticated, bad body"
    );

    assert_eq!(h.kms_calls().await, 0, "no KMS call");
    assert_eq!(Harness::hits(&h.cp).await, 0, "no material fetch");
    assert_eq!(Harness::hits(&h.upstream).await, 0, "no upstream call");
    assert!(h.audit.events().is_empty());
}

pub(super) async fn get_grants(h: &Harness, token: Option<&str>) -> (StatusCode, Vec<u8>) {
    let mut req = Request::get("/v1/grants");
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let resp = h
        .app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, body.to_vec())
}

/// `GET /v1/grants`: the calling agent's unexpired grants with the origin each may be sent
/// to; names, ids, modes and origins only.
#[tokio::test]
async fn grants_lists_the_calling_agents_grants() {
    let h = harness(Setup::default()).await;
    let now = time::OffsetDateTime::now_utc();
    let later = now + time::Duration::hours(1);
    h.grants.set(
        AGENT,
        vec![
            grant(SECRET, "UPSTREAM_KEY", Some(later)),
            grant(UNBOUND, "NOT_HERE", None),
            // Expired since the control plane answered: filtered by the gateway too.
            grant(DEAD, "OLD", Some(now - time::Duration::seconds(1))),
        ],
    );
    h.grants
        .set(Uuid::now_v7(), vec![grant(INTERNAL, "OTHER_AGENT", None)]);

    let (status, body) = get_grants(&h, Some(h.token.as_str())).await;
    assert_eq!(status, StatusCode::OK);
    let list: GrantList = serde_json::from_slice(&body).unwrap();
    assert_eq!(list.agent_id, AGENT);
    let later = time::OffsetDateTime::from_unix_timestamp(later.unix_timestamp()).unwrap();
    assert_eq!(
        list.grants,
        vec![
            GrantView {
                database: None,
                secret_id: SECRET,
                public_id: None,
                secret_name: "UPSTREAM_KEY".to_owned(),
                project: None,
                environment: None,
                mode: "relay".to_owned(),
                expires_at: list.grants[0].expires_at,
                current_version: Some(1),
                allowed_origin: Some(h.origin()),
            },
            GrantView {
                database: None,
                secret_id: UNBOUND,
                public_id: None,
                secret_name: "NOT_HERE".to_owned(),
                project: None,
                environment: None,
                mode: "relay".to_owned(),
                expires_at: None,
                current_version: Some(1),
                allowed_origin: None,
            },
        ]
    );
    assert_eq!(
        list.grants[0].expires_at.map(|t| t.unix_timestamp()),
        Some(later.unix_timestamp())
    );
    // Only the documented fields: nothing that could carry a value.
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let mut keys: Vec<&str> = v["grants"][0]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "allowed_origin",
            "current_version",
            "expires_at",
            "mode",
            "secret_id",
            "secret_name"
        ]
    );
    assert_clean("grants response", &body);
    assert_eq!(h.kms_calls().await, 0, "listing grants decrypts nothing");
    assert_eq!(Harness::hits(&h.cp).await, 0, "no material fetch");
}

#[tokio::test]
async fn grants_requires_a_valid_agent_token() {
    let h = harness(Setup::default()).await;
    let expired = h.signer.sign(&agent_claims(ORG, AUDIENCE, -120)).unwrap();
    let wrong_aud = h
        .signer
        .sign(&agent_claims(ORG, "control-plane", 600))
        .unwrap();
    for token in [
        None,
        Some("x"),
        Some(expired.as_str()),
        Some(wrong_aud.as_str()),
    ] {
        let (status, _) = get_grants(&h, token).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(h.grants.calls(), 0, "no grant lookup before authentication");
}

/// A call that names no version is never sent with a guessed one: when the grants could not be read to find the
/// newest, it is refused even if the next read works.
#[tokio::test]
async fn a_call_without_a_version_is_refused_when_the_newest_could_not_be_read() {
    let h = harness(Setup::default()).await;
    let call = || async {
        let resp = h
            .app
            .clone()
            .oneshot(
                Request::post("/v1/relay")
                    .header("authorization", format!("Bearer {}", h.token))
                    .body(Body::from(
                        serde_json::json!({
                            "secret_id": SECRET, "method": "GET", "url": format!("{}/x", h.origin())
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    };
    h.grants
        .fail_next
        .store(2, std::sync::atomic::Ordering::SeqCst);
    let (status, body) = call().await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert!(body.contains("grants_unavailable"), "{body}");
    assert_eq!(h.kms_calls().await, 0);
    assert_eq!(Harness::hits(&h.upstream).await, 0);
    assert_eq!(h.outcomes(), ["grants_unavailable"]);
}

#[tokio::test]
async fn grants_unavailable_is_a_fixed_502() {
    let h = harness(Setup::default()).await;
    let failing = StubGrants {
        fail: true,
        ..StubGrants::default()
    };
    let relay = Relay::new(
        Arc::new(AgentAuth::new(
            ORG,
            Arc::new(StubJwks::with(vec![h.signer.jwk().clone()])),
            JwksSettings::default(),
        )),
        Arc::new(failing),
        Bindings {
            org_id: ORG,
            bindings: Vec::new(),
            aws_bindings: Vec::new(),
            gcp_bindings: Vec::new(),
            ssh_bindings: Vec::new(),
            pg: Vec::new(),
            git_bindings: Vec::new(),
            mcp_upstreams: Vec::new(),
        },
        Decryptor::new(
            ORG,
            Arc::new(
                ControlPlane::new(h.cp.uri().parse().unwrap(), ORG, "s".repeat(32).into()).unwrap(),
            ),
            Arc::new(
                OpenBaoTransit::new(&h.bao.uri(), key(), BaoToken::new("bao".to_owned())).unwrap(),
            ),
            Arc::new(DekCache::new(CacheSettings::default())),
        ),
        h.resolver.clone(),
        h.audit.clone(),
        RelayOptions::default(),
    );
    let app = app::build(AppState::new(Arc::new(ReadyFlag::new(true))).with_relay(Arc::new(relay)));
    let resp = app
        .clone()
        .oneshot(
            Request::get("/v1/grants")
                .header("authorization", format!("Bearer {}", h.token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&body).contains("grants_unavailable"));

    // `/v1/relay` fails closed: no fetch, no unwrap, audited with the agent.
    let resp = app
        .oneshot(
            Request::post("/v1/relay")
                .header("authorization", format!("Bearer {}", h.token))
                .body(Body::from(
                    serde_json::json!({
                        "secret_id": SECRET, "version": 1, "method": "GET",
                        "url": format!("{}/x", h.origin())
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&body).contains("grants_unavailable"));
    assert_eq!(h.kms_calls().await, 0);
    assert_eq!(Harness::hits(&h.cp).await, 0);
    let ev = h.audit.events();
    assert_eq!(
        ev.iter().map(|e| (e.kind, e.agent_id)).collect::<Vec<_>>(),
        [(EventKind::Denied(Outcome::GrantsUnavailable), AGENT)]
    );
    assert!(ev[0].host.is_none());
}

/// Agent data model v2, V5: the limits on a grant and its agent are checked before any decrypt. A denied method,
/// a call that waits for approval and a used-up rate are refused with their own reason; an allowed call relays.
#[tokio::test]
async fn limits_refuse_before_any_decrypt_call() {
    let h = harness(Setup::default()).await;
    let limits: Vec<ls_agent_token::limits::Limits> = serde_json::from_value(serde_json::json!([
            {"v": 1, "rules": [
                {"methods": ["GET"], "paths": ["/ok*"], "effect": "allow", "rate": {"max": 1, "per": "hour"}},
                {"methods": ["POST"], "effect": "approve"},
            ]},
        ]))
        .unwrap();
    let mut g = grant(SECRET, "STRIPE_KEY", None);
    g.limits = limits;
    h.grants.set(AGENT, vec![g]);
    let reason = |raw: &[u8]| String::from_utf8_lossy(raw).into_owned();
    // No rule matches: denied.
    let (status, raw) = h.relay_get(SECRET, &format!("{}/other", h.origin())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        reason(&raw).contains("\"limit_denied\""),
        "{}",
        reason(&raw)
    );
    // A rule wants approval.
    let (status, raw) = h
        .call(
            Some(h.token.as_str()),
            serde_json::json!({"secret_id": SECRET, "version": 1, "method": "POST",
                                   "url": format!("{}/ok", h.origin())}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        reason(&raw).contains("\"approval_required\""),
        "{}",
        reason(&raw)
    );
    assert_eq!(h.kms_calls().await, 0, "no KMS decrypt call");
    // The first allowed call goes through to the upstream's 404; the second is over the rate.
    let (status, _) = h.relay_get(SECRET, &format!("{}/ok", h.origin())).await;
    assert_eq!(status, StatusCode::OK);
    let (status, raw) = h.relay_get(SECRET, &format!("{}/ok", h.origin())).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        reason(&raw).contains("\"rate_limited\""),
        "{}",
        reason(&raw)
    );
    // The ledger is told which of them it was.
    let refused: Vec<_> = h
        .audit
        .events()
        .into_iter()
        .filter(|e| matches!(e.kind, EventKind::Denied(_)))
        .map(|e| e.refused_by)
        .collect();
    assert_eq!(
        refused,
        [
            Some("limit_denied"),
            Some("approval_required"),
            Some("rate_limited"),
        ]
    );
}

/// A header that has the service run another method is refused where limits check the method, and passed on where
/// there are none.
#[tokio::test]
async fn a_method_override_header_does_not_get_around_the_limits() {
    let call = |h: &Harness, name: &str| {
        serde_json::json!({"secret_id": SECRET, "version": 1, "method": "POST",
                               "url": format!("{}/ok", h.origin()), "headers": {name: "DELETE"}})
    };
    let h = harness(Setup::default()).await;
    let (status, _) = h
        .call(Some(h.token.as_str()), call(&h, "X-HTTP-Method-Override"))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(Harness::hits(&h.upstream).await, 1);

    let h = harness(Setup::default()).await;
    let mut g = grant(SECRET, "STRIPE_KEY", None);
    g.limits = serde_json::from_value(serde_json::json!([
        {"v": 1, "rules": [{"methods": ["POST"], "effect": "allow"}]},
    ]))
    .unwrap();
    h.grants.set(AGENT, vec![g]);
    for name in [
        "X-HTTP-Method-Override",
        "x-http-method",
        "X-Method-Override",
        "X_HTTP_Method_Override",
    ] {
        let (status, raw) = h.call(Some(h.token.as_str()), call(&h, name)).await;
        let body = String::from_utf8_lossy(&raw);
        assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {body}");
        assert!(body.contains("\"limit_denied\""), "{body}");
        assert!(
            body.contains(&name.to_lowercase().replace('_', "-")),
            "{body}"
        );
    }
    assert_eq!(Harness::hits(&h.upstream).await, 0, "nothing was sent");
}

/// A source that answers every held call the same way, and remembers what it was asked.
struct StubApprovals {
    answer: crate::approvals::Held,
    asked: std::sync::Mutex<Vec<(Uuid, Uuid, String)>>,
    released: std::sync::Mutex<Vec<String>>,
}

fn one_call_pass() -> Arc<StubApprovals> {
    Arc::new(StubApprovals {
        answer: crate::approvals::Held::Pass(Some("apv_abcdefghij1234".into())),
        asked: std::sync::Mutex::new(Vec::new()),
        released: std::sync::Mutex::new(Vec::new()),
    })
}

impl crate::approvals::ApprovalSource for StubApprovals {
    fn held<'a>(
        &'a self,
        call: crate::approvals::HeldCall<'a>,
    ) -> crate::approvals::HeldFuture<'a> {
        self.asked.lock().unwrap().push((
            call.agent_id,
            call.secret_id,
            call.rule_sha256.to_owned(),
        ));
        let answer = self.answer.clone();
        Box::pin(async move { Some(answer) })
    }

    fn release(
        &self,
        _agent_id: Uuid,
        approval_id: String,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        self.released.lock().unwrap().push(approval_id);
        Box::pin(async {})
    }

    /// Its answer, as one to a request for access.
    fn ask_for_access(
        &self,
        ask: crate::access_requests::Ask,
    ) -> crate::access_requests::AskedFuture<'_> {
        use crate::access_requests::Asked;
        use crate::approvals::Held;
        let waiting = |by_user| Asked::Waiting {
            request_id: "acr_abcdefghij1234".into(),
            by_user,
            closes_at: "2026-12-30T09:00:00Z".into(),
        };
        self.asked
            .lock()
            .unwrap()
            .push((ask.agent_id, Uuid::nil(), ask.reason));
        let answer = match &self.answer {
            Held::Waiting(_) => Some(waiting(true)),
            Held::Pass(Some(_)) => Some(waiting(false)),
            Held::Pass(None) => Some(Asked::NotFound),
            Held::Denied(_) => Some(Asked::Refused {
                status: 409,
                why: "This was denied less than an hour ago.".into(),
            }),
            Held::Busy => None,
        };
        Box::pin(async move { answer })
    }

    /// Knows the one approval of its answer.
    fn status<'a>(
        &'a self,
        _agent_id: Uuid,
        approval_id: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Option<crate::approvals::Status>> + Send + 'a>,
    > {
        use crate::approvals::{Held, Status};
        let stands = match &self.answer {
            Held::Pass(Some(id)) if id == approval_id => Some(Status::Approved),
            Held::Waiting(Some(id)) if id == approval_id => Some(Status::Waiting),
            Held::Denied(Some(id)) if id == approval_id => Some(Status::Denied),
            Held::Busy => None,
            _ => Some(Status::Unknown),
        };
        Box::pin(async move { stands })
    }

    /// One request opened a server, and any other keys.
    fn opened_server<'a>(
        &'a self,
        _agent_id: Uuid,
        request_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send + 'a>> {
        let opened = (request_id == "acr_mcpserver12345").then(|| "linear".to_owned());
        Box::pin(async move { opened })
    }
}

/// Review of V6: a one-call pass is given back when the call fails before it is sent, and used once it is.
#[tokio::test]
async fn a_one_call_pass_comes_back_when_the_call_is_never_sent() {
    let source = Arc::new(StubApprovals {
        answer: crate::approvals::Held::Pass(Some("apv_abcdefghij1234".into())),
        asked: std::sync::Mutex::new(Vec::new()),
        released: std::sync::Mutex::new(Vec::new()),
    });
    let h = harness(Setup {
        approvals: Some(source.clone()),
        ..Setup::default()
    })
    .await;
    let mut g = grant(SECRET, "STRIPE_KEY", None);
    g.limits = serde_json::from_value(serde_json::json!([
        {"v": 1, "rules": [{"methods": ["GET"], "effect": "approve"}]},
    ]))
    .unwrap();
    h.grants.set(AGENT, vec![g]);
    // A host the binding doesn't allow: refused after the pass, before anything is sent.
    let (status, _) = h.relay_get(SECRET, "https://elsewhere.example/ok").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for _ in 0..50 {
        if !source.released.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(*source.released.lock().unwrap(), ["apv_abcdefghij1234"]);
    // Sent upstream: the pass is used, not given back.
    let (status, _) = h.relay_get(SECRET, &format!("{}/ok", h.origin())).await;
    assert_eq!(status, StatusCode::OK);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(source.released.lock().unwrap().len(), 1);
}

pub(super) fn answering(answer: crate::approvals::Held) -> Setup {
    Setup {
        approvals: Some(Arc::new(StubApprovals {
            answer,
            asked: std::sync::Mutex::new(Vec::new()),
            released: std::sync::Mutex::new(Vec::new()),
        })),
        ..Setup::default()
    }
}

/// The refusal links to the approval, and `GET /v1/approvals/{id}` says how it stands, to its agent only.
#[tokio::test]
async fn a_held_call_links_to_its_approval_and_the_agent_can_ask_how_it_stands() {
    use crate::approvals::Held;
    const ID: &str = "apv_abcdefghij1234";
    let h = harness(answering(Held::Waiting(Some(ID.into())))).await;
    let mut g = grant(SECRET, "STRIPE_KEY", None);
    g.limits = serde_json::from_value(serde_json::json!([
        {"v": 1, "rules": [{"methods": ["GET"], "effect": "approve"}]},
    ]))
    .unwrap();
    h.grants.set(AGENT, vec![g]);
    let (status, raw) = h.relay_get(SECRET, &format!("{}/ok", h.origin())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let body = String::from_utf8_lossy(&raw);
    let link = format!("\"approval_url\":\"https://console.test/#/access/approvals/{ID}\"");
    assert!(body.contains(&link), "{body}");

    let ask = async |h: &Harness, token: Option<&str>, path: &str| {
        let mut req = Request::get(format!("/v1/approvals/{path}"));
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let r = h
            .app
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = r.status().as_u16();
        let body = r.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        (status, body)
    };
    let token = Some(h.token.as_str());
    let (status, body) = ask(&h, token, ID).await;
    assert_eq!((status, &body["status"]), (200, &"waiting".into()));
    assert_eq!(ask(&h, None, ID).await.0, 401);
    assert_eq!(ask(&h, token, "apv_zzzzzzzzzz1234").await.0, 404);
    assert_eq!(ask(&h, token, &format!("{ID}?wait=soon")).await.0, 400);
    for (answer, status) in [
        (Held::Pass(Some(ID.into())), "approved"),
        (Held::Denied(Some(ID.into())), "denied"),
    ] {
        let h = harness(answering(answer)).await;
        let (code, body) = ask(&h, Some(&h.token), &format!("{ID}?wait=5")).await;
        assert_eq!((code, &body["status"]), (200, &status.into()));
    }
    // Not known is never read as an answer.
    let h = harness(answering(Held::Busy)).await;
    assert_eq!(ask(&h, Some(&h.token), ID).await.0, 502);
    let h = harness(Setup::default()).await;
    assert_eq!(ask(&h, Some(&h.token), ID).await.0, 502);
}

/// Both events of a call a person let through name the approval; a call no limit held names none.
#[tokio::test]
async fn the_ledger_events_of_an_approved_call_name_its_approval() {
    let setup = || Setup {
        approvals: Some(one_call_pass()),
        ..Setup::default()
    };
    let h = harness(setup()).await;
    let (status, _) = h.relay_get(SECRET, &format!("{}/ok", h.origin())).await;
    assert_eq!(status, StatusCode::OK);
    let events = h.audit.events();
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|e| e.approval_id.is_none()));

    let h = harness(setup()).await;
    let mut g = grant(SECRET, "STRIPE_KEY", None);
    g.limits = serde_json::from_value(serde_json::json!([
        {"v": 1, "rules": [{"methods": ["GET"], "effect": "approve"}]},
    ]))
    .unwrap();
    h.grants.set(AGENT, vec![g]);
    let (status, _) = h.relay_get(SECRET, &format!("{}/ok", h.origin())).await;
    assert_eq!(status, StatusCode::OK);
    let events = h.audit.events();
    let named: Vec<_> = events
        .iter()
        .map(|e| (e.kind, e.approval_id.as_deref()))
        .collect();
    assert_eq!(
        named,
        [
            (EventKind::Attempt, Some("apv_abcdefghij1234")),
            (EventKind::Outcome(Outcome::Ok), Some("apv_abcdefghij1234")),
        ]
    );
}

/// A call a rule holds for approval asks the control plane: `waiting` refuses it with the approval to decide,
/// `pass` lets it through to the upstream.
#[tokio::test]
async fn a_held_call_waits_for_a_person_and_goes_through_once_approved() {
    for (answer, want) in [
        (
            crate::approvals::Held::Waiting(Some("apv_abcdefghij1234".into())),
            StatusCode::FORBIDDEN,
        ),
        (crate::approvals::Held::Pass(None), StatusCode::OK),
    ] {
        let source = Arc::new(StubApprovals {
            answer,
            asked: std::sync::Mutex::new(Vec::new()),
            released: std::sync::Mutex::new(Vec::new()),
        });
        let h = harness(Setup {
            approvals: Some(source.clone()),
            ..Setup::default()
        })
        .await;
        let mut g = grant(SECRET, "STRIPE_KEY", None);
        g.limits = serde_json::from_value(serde_json::json!([
            {"v": 1, "rules": [{"methods": ["GET"], "effect": "approve"}]},
        ]))
        .unwrap();
        h.grants.set(AGENT, vec![g]);
        let (status, raw) = h.relay_get(SECRET, &format!("{}/ok", h.origin())).await;
        assert_eq!(status, want, "{}", String::from_utf8_lossy(&raw));
        if want == StatusCode::FORBIDDEN {
            let body = String::from_utf8_lossy(&raw);
            assert!(body.contains("\"approval_required\""), "{body}");
            assert!(body.contains("\"apv_abcdefghij1234\""), "{body}");
            assert_eq!(h.kms_calls().await, 0, "no KMS decrypt call");
        }
        let asked = source.asked.lock().unwrap().clone();
        assert_eq!(asked.len(), 1);
        assert_eq!(
            (asked[0].0, asked[0].1, asked[0].2.len()),
            (AGENT, SECRET, 64)
        );
    }
}

/// Spec "No grant" / "Caller without a grant": `403`, no material fetch, no KMS decrypt, no
/// DNS, no upstream call; the denial is audited with the agent id.
#[tokio::test]
async fn no_grant_makes_no_decrypt_call() {
    let h = harness(Setup::default()).await;
    // A grant for another secret, and one for this secret held by another agent.
    h.grants.set(AGENT, vec![grant(DEAD, "OTHER_SECRET", None)]);
    h.grants
        .set(Uuid::now_v7(), vec![grant(SECRET, "NOT_YOURS", None)]);
    let (status, raw) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&raw).contains("\"no_grant\""));
    assert_clean("no-grant response", &raw);

    assert_eq!(h.kms_calls().await, 0, "no KMS decrypt call");
    assert_eq!(Harness::hits(&h.cp).await, 0, "no material fetch");
    assert_eq!(Harness::hits(&h.upstream).await, 0, "no upstream call");
    assert!(h.resolver.lookups.lock().unwrap().is_empty(), "no DNS");
    let ev = h.audit.events();
    assert_eq!(ev.len(), 1, "the denial is audited, no attempt");
    let e = &ev[0];
    assert_eq!(
        (e.kind, e.agent_id, e.secret_id, e.status, e.host.as_deref()),
        (
            EventKind::Denied(Outcome::NoGrant),
            AGENT,
            SECRET,
            None,
            None
        )
    );
    h.assert_audit_clean();
}

/// An expired grant is refused before unwrap, including one that expires while its set is
/// still cached (the expiry is re-checked on every call).
#[tokio::test]
async fn expired_grant_is_refused_before_unwrap() {
    let h = harness(Setup::default()).await;
    let now = time::OffsetDateTime::now_utc();
    h.grants.set(
        AGENT,
        vec![grant(SECRET, "OLD", Some(now - time::Duration::seconds(1)))],
    );
    let (status, raw) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&raw).contains("\"no_grant\""));
    assert_eq!(h.kms_calls().await, 0, "no KMS decrypt call");
    assert_eq!(Harness::hits(&h.cp).await, 0, "no material fetch");
    assert_eq!(h.outcomes(), ["no_grant"]);

    // Expires 1 s from now; the 10 s cache keeps serving the set, the expiry still bites.
    let h = harness(Setup::default()).await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string("fine"))
        .mount(&h.upstream)
        .await;
    let soon = time::OffsetDateTime::now_utc() + time::Duration::milliseconds(1500);
    h.grants.set(AGENT, vec![grant(SECRET, "SOON", Some(soon))]);
    let (status, _) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
    assert_eq!(status, StatusCode::OK);
    let kms_before = h.kms_calls().await;
    let wait = soon - time::OffsetDateTime::now_utc() + time::Duration::milliseconds(100);
    tokio::time::sleep(wait.try_into().unwrap_or(Duration::ZERO)).await;
    let (status, raw) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_clean("expired-grant response", &raw);
    assert_eq!(h.grants.calls(), 1, "served from the cache");
    assert_eq!(h.kms_calls().await, kms_before, "no further KMS call");
    assert_eq!(
        Harness::hits(&h.upstream).await,
        1,
        "no second upstream call"
    );
    assert_eq!(h.outcomes(), ["ok", "no_grant"]);
    assert!(h.audit.events().iter().all(|e| e.agent_id == AGENT));
}

/// A revoked grant stops working once the cached set is older than the cache TTL, even with
/// the data key still cached.
#[tokio::test]
async fn revoked_grant_stops_within_the_cache_ttl() {
    let ttl = Duration::from_millis(400);
    let h = harness(Setup {
        grant_ttl: ttl,
        ..Setup::default()
    })
    .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string("fine"))
        .mount(&h.upstream)
        .await;
    let (status, _) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.grants.calls(), 1);
    let kms_before = h.kms_calls().await;
    let cp_before = Harness::hits(&h.cp).await;

    // Revoked in the control plane.
    h.grants.set(AGENT, Vec::new());
    tokio::time::sleep(ttl + Duration::from_millis(50)).await;
    let (status, raw) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&raw).contains("\"no_grant\""));
    assert_eq!(h.grants.calls(), 2, "re-read after the TTL");
    assert_eq!(h.kms_calls().await, kms_before, "no KMS call");
    assert_eq!(Harness::hits(&h.cp).await, cp_before, "no material fetch");
    assert_eq!(
        Harness::hits(&h.upstream).await,
        1,
        "no second upstream call"
    );
    assert_eq!(h.outcomes(), ["ok", "no_grant"]);
    assert!(h.audit.events().iter().all(|e| e.agent_id == AGENT));
    h.assert_audit_clean();
}

#[tokio::test]
async fn malformed_requests_are_400() {
    let h = harness(Setup::default()).await;
    let o = h.origin();
    for bad in [
        serde_json::json!({}),
        serde_json::json!({ "secret_id": SECRET, "version": 0, "method": "GET", "url": format!("{o}/") }),
        serde_json::json!({ "secret_id": SECRET, "version": 1, "method": "GET", "url": "ftp://x/" }),
        serde_json::json!({ "secret_id": SECRET, "version": 1, "method": "CONNECT", "url": format!("{o}/") }),
        serde_json::json!({ "secret_id": SECRET, "version": 1, "method": "GET", "url": format!("{o}/"), "headers": [["bad header", "x"]] }),
        serde_json::json!({ "secret_id": SECRET, "version": 1, "method": "GET", "url": format!("{o}/"), "body": "a", "body_base64": "YQ==" }),
        serde_json::json!({ "secret_id": SECRET, "version": 1, "method": "GET", "url": format!("{o}/"), "extra": 1 }),
    ] {
        let (status, _) = h.call(Some(h.token.as_str()), bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(h.kms_calls().await, 0);
}
