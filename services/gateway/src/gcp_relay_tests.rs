//! Google Cloud calls the gateway signs in for an agent (`/v1/relay` with a Google binding). Google's token services
//! and the API that is called are one stub, so what each is sent can be read.

use wiremock::matchers::{method, path};

use super::*;
use crate::audit::EventKind;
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
