//! Google Cloud calls the gateway signs in for an agent (`/v1/relay` with a Google binding). Google's token services
//! and the API that is called are one stub, so what each is sent can be read.

use wiremock::matchers::{method, path};

use super::*;
use crate::audit::{Cloud, CloudEventKind, EventKind};
use crate::gcp_calls::{GcpAccess, GcpBinding};
use crate::gcp_key::GoogleEndpoints;
use crate::workload_issuer::tests::part;

const PROVIDER: &str =
    "projects/123/locations/global/workloadIdentityPools/agents/providers/locksmith";
const ACCOUNT_EMAIL: &str = "reports@acme-prod.iam.gserviceaccount.com";
const FEDERATED: &str = "federated-token-0123456789";
const AS_ACCOUNT: &str = "service-account-token-0123456789";
const BUCKET: &str = "https://storage.googleapis.com/storage/v1/b/reports";

fn google_binding(account: Option<&str>) -> GcpBinding {
    GcpBinding {
        secret_id: VEND,
        provider: PROVIDER.into(),
        service_account: account.map(str::to_owned),
        vend: false,
        workspace: "org_7Hq2Lm".into(),
        subject: "sec_cloudrole0001".into(),
    }
}

/// Google, whose API answers with the tokens it was called with, as an unfriendly one could.
async fn google(sts: ResponseTemplate) -> MockServer {
    let google = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/sts"))
        .respond_with(sts)
        .mount(&google)
        .await;
    Mock::given(method("POST"))
        .and(path(format!(
            "/v1/projects/-/serviceAccounts/{ACCOUNT_EMAIL}:generateAccessToken"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessToken": AS_ACCOUNT, "expireTime": "2030-01-01T00:00:00Z"
        })))
        .mount(&google)
        .await;
    Mock::given(path("/storage/v1/b/reports"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(format!("{FEDERATED} {AS_ACCOUNT} end")),
        )
        .mount(&google)
        .await;
    google
}

fn exchanged() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "access_token": FEDERATED, "expires_in": 3600, "token_type": "Bearer",
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"
    }))
}

fn access(google: &MockServer) -> GcpAccess {
    let uri = google.uri();
    let http =
        crate::http_client::build(Duration::from_secs(5), Duration::from_secs(10), None).unwrap();
    let mut access = GcpAccess::new(
        Arc::new(crate::workload_issuer::tests::issuer()),
        http,
        GoogleEndpoints {
            sts_url: format!("{uri}/sts"),
            iam_credentials: uri.clone(),
            ..Default::default()
        },
    );
    access.service_endpoint = Some(uri);
    access
}

fn harness(binding: GcpBinding, grant: Grant, access: Option<GcpAccess>) -> Harness {
    let bindings = Bindings {
        gcp_bindings: vec![binding],
        ..no_bindings()
    };
    Harness::start_with(bindings, vec![grant], MemoryAudit::default(), |r| {
        r.with_gcp(access)
    })
}

async fn relay(h: &Harness, method: &str, url: &str) -> (StatusCode, Value) {
    let call = json!({
        "secret_id": VEND, "method": method, "url": url, "version": 7,
        "headers": [["Authorization", "Bearer the-agents-own"]],
    });
    let (status, body) = h.send("/v1/relay", Some(&h.token), call).await;
    (status, serde_json::from_str(&body).unwrap())
}

/// The requests Google got at `path`.
async fn at(google: &MockServer, path: &str) -> Vec<wiremock::Request> {
    let all = google.received_requests().await.unwrap();
    all.into_iter().filter(|r| r.url.path() == path).collect()
}

#[tokio::test]
async fn a_call_is_signed_in_for_the_agent_and_no_google_credential_comes_back() {
    let google = google(exchanged()).await;
    let h = harness(
        google_binding(Some(ACCOUNT_EMAIL)),
        grant(VEND, "relay", None),
        Some(access(&google)),
    );
    for _ in 0..2 {
        let (status, answer) = relay(&h, "GET", BUCKET).await;
        assert_eq!(
            (status, &answer["status"]),
            (StatusCode::OK, &json!(200)),
            "{answer}"
        );
        let text = answer.to_string();
        assert!(text.contains("[REDACTED:SECRET] end"), "{text}");
        assert!(!text.contains(AS_ACCOUNT));
    }

    // One sign-in for both calls, with an identity token of this workspace and cloud role, for this provider only.
    let asked = at(&google, "/sts").await;
    assert_eq!(asked.len(), 1);
    let form: std::collections::BTreeMap<String, String> =
        url::form_urlencoded::parse(&asked[0].body)
            .into_owned()
            .collect();
    assert_eq!(form["audience"], format!("//iam.googleapis.com/{PROVIDER}"));
    let claims = part(&form["subject_token"], 1);
    assert_eq!(
        claims["iss"],
        "https://gateway.example/v1/workload/org_7Hq2Lm"
    );
    assert_eq!(claims["sub"], "sec_cloudrole0001");
    assert_eq!(
        claims["aud"],
        format!("https://iam.googleapis.com/{PROVIDER}")
    );

    let calls = at(&google, "/storage/v1/b/reports").await;
    assert_eq!(calls.len(), 2);
    let sent: Vec<_> = calls[0].headers.get_all("authorization").iter().collect();
    assert_eq!(sent, [&format!("Bearer {AS_ACCOUNT}")]);
    assert_eq!(h.fetches(), 0, "nothing is decrypted");

    let events = h.audit.events();
    assert_eq!(events.len(), 4);
    assert_eq!(events[0].kind, EventKind::Attempt);
    assert_eq!(events[0].host.as_deref(), Some("storage.googleapis.com"));
    assert_eq!(events[0].version, 0, "a cloud role has no version");
    assert_eq!(events[1].kind, EventKind::Outcome(Outcome::Ok));

    let (_, grants) = h.get("/v1/grants").await;
    let grants: Value = serde_json::from_str(&grants).unwrap();
    assert_eq!(
        grants["grants"][0]["allowed_origin"],
        "https://*.googleapis.com"
    );
}

#[tokio::test]
async fn without_a_service_account_the_provider_s_own_token_is_used() {
    let google = google(exchanged()).await;
    let h = harness(
        google_binding(None),
        grant(VEND, "relay", None),
        Some(access(&google)),
    );
    let (status, answer) = relay(&h, "GET", BUCKET).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(!answer.to_string().contains(FEDERATED));
    let calls = at(&google, "/storage/v1/b/reports").await;
    assert_eq!(
        calls[0].headers["authorization"],
        format!("Bearer {FEDERATED}")
    );
}

#[tokio::test]
async fn a_refused_call_signs_in_nowhere() {
    let google = google(exchanged()).await;
    let relay_grant = || grant(VEND, "relay", None);
    let ended = Grant {
        expires_at: Some(OffsetDateTime::now_utc() - time::Duration::seconds(1)),
        ..relay_grant()
    };
    let keys = "https://iam.googleapis.com/v1/projects/p/serviceAccounts/a/keys";
    for (grant, url, why, says) in [
        (
            relay_grant(),
            "https://example.com/",
            "denied",
            "Google API",
        ),
        (relay_grant(), keys, "denied", "credential"),
        (
            relay_grant(),
            "https://www.googleapis.com/batch/drive/v3",
            "denied",
            "one at a time",
        ),
        (ended, BUCKET, "no_grant", ""),
        (
            grant(VEND, "delegate", Some(s3_scope())),
            BUCKET,
            "no_grant",
            "",
        ),
    ] {
        let h = harness(
            google_binding(Some(ACCOUNT_EMAIL)),
            grant,
            Some(access(&google)),
        );
        let (status, answer) = relay(&h, "POST", url).await;
        assert_eq!(
            (status, &answer["error"]),
            (StatusCode::FORBIDDEN, &json!(why)),
            "{url}"
        );
        assert!(
            answer["message"].as_str().unwrap_or("").contains(says),
            "{answer}"
        );
    }
    assert!(google.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_sign_in_that_fails_says_what_to_check_and_never_google_s_words() {
    let no = ResponseTemplate::new(400).set_body_json(
        json!({"error": "invalid_grant", "error_description": "issuer not trusted by acme"}),
    );
    let refusing = google(no).await;
    let down = google(ResponseTemplate::new(503)).await;
    for (access, slug) in [
        (Some(access(&refusing)), "gcp_refused"),
        (Some(access(&down)), "gcp_unreachable"),
        (None, "gcp_identity_missing"),
    ] {
        let h = harness(
            google_binding(Some(ACCOUNT_EMAIL)),
            grant(VEND, "relay", None),
            access,
        );
        let (status, answer) = relay(&h, "GET", BUCKET).await;
        assert_eq!(
            (status, &answer["error"]),
            (StatusCode::BAD_GATEWAY, &json!(slug))
        );
        assert!(!answer["message"].as_str().unwrap().is_empty());
        assert!(!answer.to_string().contains("acme"));
    }
    assert!(at(&refusing, "/storage/v1/b/reports").await.is_empty());
}

/// A binding that hands tokens out, and a grant that says a token is not narrowed.
fn handing_out() -> GcpBinding {
    GcpBinding {
        vend: true,
        ..google_binding(Some(ACCOUNT_EMAIL))
    }
}

fn everything() -> Grant {
    grant(VEND, "delegate", Some(scope(&["*"], &["*"])))
}

async fn ask(h: &Harness, body: Value) -> (StatusCode, Value) {
    let (status, body) = h.send("/v1/gcp/credentials", Some(&h.token), body).await;
    (status, serde_json::from_str(&body).unwrap())
}

#[tokio::test]
async fn a_token_is_handed_out_as_the_service_account_and_written_down_first() {
    let google = google(exchanged()).await;
    let h = harness(handing_out(), everything(), Some(access(&google)));
    let before = OffsetDateTime::now_utc().unix_timestamp();
    let (status, answer) = ask(&h, json!({"duration_secs": 7200})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["access_token"], AS_ACCOUNT);
    assert_eq!(answer["token_type"], "Bearer");
    assert_eq!(answer["service_account"], ACCOUNT_EMAIL);
    assert!((3540..=3600).contains(&answer["expires_in"].as_i64().unwrap()));
    let ends = OffsetDateTime::parse(
        answer["expires_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap()
    .unix_timestamp();
    assert!(
        (before + 3600..before + 3660).contains(&ends),
        "an hour at most"
    );
    assert!(!answer.to_string().contains(FEDERATED));

    let made = at(
        &google,
        &format!("/v1/projects/-/serviceAccounts/{ACCOUNT_EMAIL}:generateAccessToken"),
    )
    .await;
    let sent: Value = serde_json::from_slice(&made[0].body).unwrap();
    assert_eq!(sent["lifetime"], "3600s");

    let ev = h.audit.cloud_events();
    assert_eq!(ev.len(), 1);
    assert_eq!(
        (
            ev[0].kind,
            ev[0].secret_id,
            &ev[0].cloud,
            ev[0].duration_secs
        ),
        (CloudEventKind::Issued, VEND, &Cloud::Gcp, Some(3600))
    );
    assert!(!format!("{ev:?}").contains(AS_ACCOUNT));
}

#[tokio::test]
async fn a_token_lasts_fifteen_minutes_unless_asked_and_never_longer_than_the_grant() {
    let google = google(exchanged()).await;
    let capped = |secs| Grant {
        scope: Some(AwsGrantScope {
            max_duration_secs: Some(secs),
            ..scope(&["*"], &["*"])
        }),
        ..everything()
    };
    for (grant, asked, secs) in [
        (everything(), json!({}), 900),
        (
            capped(1200),
            json!({"secret_id": VEND, "duration_secs": 3600}),
            1200,
        ),
        (capped(300), json!({}), 300),
        (capped(300), json!({"duration_secs": 900}), 300),
    ] {
        let h = harness(handing_out(), grant, Some(access(&google)));
        let (status, answer) = ask(&h, asked).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(h.audit.cloud_events()[0].duration_secs, Some(secs));
    }
    // Nor than what is left of the access.
    let ends = Grant {
        expires_at: Some(OffsetDateTime::now_utc() + time::Duration::minutes(5)),
        ..everything()
    };
    let h = harness(handing_out(), ends, Some(access(&google)));
    let (status, answer) = ask(&h, json!({"duration_secs": 3600})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let secs = h.audit.cloud_events()[0].duration_secs.unwrap();
    assert!((290..=300).contains(&secs), "{secs}");
}

#[tokio::test]
async fn no_token_is_made_for_a_request_that_is_refused() {
    let google = google(exchanged()).await;
    let off = google_binding(Some(ACCOUNT_EMAIL));
    let no_account = GcpBinding {
        vend: true,
        ..google_binding(None)
    };
    let ended = Grant {
        expires_at: Some(OffsetDateTime::now_utc() - time::Duration::seconds(1)),
        ..everything()
    };
    let denied = Grant {
        limits: vec![limits("allow", "allow", "deny")],
        ..everything()
    };
    for (binding, grant, why) in [
        (off, everything(), "vend_disabled"),
        (no_account, everything(), "vend_disabled"),
        (handing_out(), grant(VEND, "relay", None), "no_grant"),
        (handing_out(), ended, "no_grant"),
        (handing_out(), denied, "limit_denied"),
        // Google could not hold the token to less than all, so it is not handed out as if it did.
        (
            handing_out(),
            grant(VEND, "delegate", Some(s3_scope())),
            "grant_not_enforceable",
        ),
        (
            handing_out(),
            grant(VEND, "delegate", Some(scope(&["*"], &["one-bucket"]))),
            "grant_not_enforceable",
        ),
    ] {
        let h = harness(binding, grant, Some(access(&google)));
        let (status, answer) = ask(&h, json!({})).await;
        assert_eq!(
            (status, &answer["error"]),
            (StatusCode::FORBIDDEN, &json!(why))
        );
        let ev = h.audit.cloud_events();
        assert!(matches!(ev[0].kind, CloudEventKind::Denied(_)), "{why}");
        assert_eq!(ev[0].cloud, Cloud::Gcp);
    }
    let h = harness(handing_out(), everything(), Some(access(&google)));
    for (body, status, why) in [
        (json!({"secret_id": NO_VEND}), 403, "not_bound"),
        (json!({"duration_secs": 60}), 400, "duration_too_short"),
        (json!({"duration_secs": "long"}), 400, "invalid_request"),
    ] {
        let (got, answer) = ask(&h, body).await;
        assert_eq!((got.as_u16(), &answer["error"]), (status, &json!(why)));
    }
    let (status, _) = h.send("/v1/gcp/credentials", None, json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(google.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn with_two_bindings_the_granted_one_is_meant() {
    let google = google(exchanged()).await;
    let other = GcpBinding {
        secret_id: NO_VEND,
        ..handing_out()
    };
    let start = |grants| {
        let bindings = Bindings {
            gcp_bindings: vec![other.clone(), handing_out()],
            ..no_bindings()
        };
        Harness::start_with(bindings, grants, MemoryAudit::default(), |r| {
            r.with_gcp(Some(access(&google)))
        })
    };
    let h = start(vec![everything()]);
    assert_eq!(ask(&h, json!({})).await.0, StatusCode::OK);
    assert_eq!(h.audit.cloud_events()[0].secret_id, VEND);
    let on_other = Grant {
        secret_id: NO_VEND,
        ..everything()
    };
    for (grants, why) in [
        (vec![everything(), on_other], "binding_ambiguous"),
        (vec![], "no_grant"),
    ] {
        assert_eq!(ask(&start(grants), json!({})).await.1["error"], why);
    }
}

#[tokio::test]
async fn a_token_that_waits_for_approval_is_made_once_it_is_given() {
    let google = google(exchanged()).await;
    let held = Grant {
        limits: vec![limits("allow", "allow", "approve")],
        ..everything()
    };
    let h = harness(handing_out(), held, Some(access(&google)));
    *h.approvals.answer.lock().unwrap() = Some(Held::Waiting(Some(APPROVAL.into())));
    let (_, answer) = ask(&h, json!({})).await;
    assert_eq!(answer["error"], "approval_required", "{answer}");
    assert!(google.received_requests().await.unwrap().is_empty());

    h.approvals.answers(Held::Pass);
    assert_eq!(ask(&h, json!({})).await.0, StatusCode::OK);
    let last = h.audit.cloud_events().pop().unwrap();
    assert_eq!(last.kind, CloudEventKind::Issued);
    assert_eq!(last.approval_id.as_deref(), Some(APPROVAL));
    let action = &h.approvals.previews()[0]["action"];
    assert_eq!(action["provider"], "gcp");
    assert_eq!(action["role"], ACCOUNT_EMAIL);
    assert_eq!(action["duration_secs"], 900);
    // A longer life is another thing to approve.
    ask(&h, json!({"duration_secs": 1800})).await;
    let asked = h.approvals.asked.lock().unwrap();
    assert_eq!(asked[0].payload_sha256, asked[1].payload_sha256);
    assert_ne!(asked[1].payload_sha256, asked[2].payload_sha256);
}

#[tokio::test]
async fn google_or_the_ledger_failing_hands_out_nothing() {
    let refusing = google(ResponseTemplate::new(403).set_body_json(
        json!({"error": "access_denied", "error_description": "no such pool: agents"}),
    ))
    .await;
    let down = google(ResponseTemplate::new(503)).await;
    for (access, why) in [
        (Some(access(&refusing)), "gcp_refused"),
        (Some(access(&down)), "gcp_unreachable"),
        (None, "gcp_identity_missing"),
    ] {
        let h = harness(handing_out(), everything(), access);
        let (status, answer) = ask(&h, json!({})).await;
        assert_eq!(
            (status, &answer["error"]),
            (StatusCode::BAD_GATEWAY, &json!(why))
        );
        assert!(!answer.to_string().contains("no such pool"));
    }

    let google = google(exchanged()).await;
    let bindings = Bindings {
        gcp_bindings: vec![handing_out()],
        ..no_bindings()
    };
    let full = MemoryAudit {
        fail: true,
        ..Default::default()
    };
    let h = Harness::start_with(bindings, vec![everything()], full, |r| {
        r.with_gcp(Some(access(&google)))
    });
    let (status, answer) = ask(&h, json!({})).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(answer["error"], "audit_failed");
    assert!(!answer.to_string().contains(AS_ACCOUNT));
}
