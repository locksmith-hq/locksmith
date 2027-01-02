//! Against Floci: real STS answers, and roles the gateway assumes.

use super::*;

// ---- Floci ----

fn floci_url() -> String {
    std::env::var("FLOCI_URL").unwrap_or_else(|_| "http://127.0.0.1:4566".into())
}

pub(super) fn http() -> reqwest::Client {
    crate::http_client::build(Duration::from_secs(5), Duration::from_secs(10), None).unwrap()
}

/// Floci's base URL when it answers; `None` skips (a failure with `E2E_REQUIRE_FLOCI=1`).
async fn floci_or_skip(test: &str) -> Option<String> {
    let base = floci_url();
    let up = http()
        .get(format!("{base}/_floci/health"))
        .send()
        .await
        .is_ok_and(|r| r.status().is_success());
    if up {
        return Some(base);
    }
    assert!(
        std::env::var("E2E_REQUIRE_FLOCI").is_err(),
        "{test}: Floci is not reachable at {base} and E2E_REQUIRE_FLOCI is set"
    );
    eprintln!("{test}: skipped, Floci is not reachable at {base}");
    None
}

fn form_enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// A SigV4-signed AWS query-protocol POST; returns (status, body). Never print a body that
/// carries credentials.
async fn aws_query(
    base: &str,
    creds: &Credentials,
    service: &str,
    params: &[(&str, &str)],
) -> (u16, String) {
    let body = params
        .iter()
        .map(|(k, v)| format!("{}={}", form_enc(k), form_enc(v)))
        .collect::<Vec<_>>()
        .join("&");
    let host = base.split_once("://").map_or(base, |(_, h)| h).to_owned();
    let ct = "application/x-www-form-urlencoded; charset=utf-8";
    let req = sigv4::Request {
        method: "POST".into(),
        path: "/".into(),
        query: String::new(),
        headers: vec![("host".into(), host), ("content-type".into(), ct.into())],
        payload_hash: sigv4::hex_sha256(body.as_bytes()),
    };
    let amz_date = sigv4::amz_date(SystemTime::now());
    let scope = Scope {
        date: amz_date[..8].to_string(),
        region: REGION.into(),
        service: service.into(),
    };
    let signed = sigv4::sign(&req, creds, &scope, &amz_date, &[]);
    let mut rb = http().post(format!("{base}/")).header("content-type", ct);
    for (k, v) in &signed.headers {
        rb = rb.header(*k, v.as_str());
    }
    let resp = rb.body(body).send().await.unwrap();
    (resp.status().as_u16(), resp.text().await.unwrap())
}

/// `sts:GetCallerIdentity` with the issued credentials; returns the caller ARN.
async fn caller_arn(base: &str, creds: &Credentials) -> String {
    let (status, text) = aws_query(
        base,
        creds,
        "sts",
        &[("Action", "GetCallerIdentity"), ("Version", "2011-06-15")],
    )
    .await;
    assert_eq!(status, 200, "GetCallerIdentity");
    let start = text.find("<Arn>").expect("Arn") + 5;
    let end = text[start..].find("</Arn>").unwrap() + start;
    text[start..end].to_owned()
}

/// Floci refuses AssumeRole on a role it does not know, so the test creates it first.
async fn floci_create_role(base: &str, role: &str) {
    let base_creds = Credentials {
        access_key_id: BASE_KEY_ID.into(),
        secret_access_key: Zeroizing::new(BASE_SECRET.into()),
        session_token: None,
    };
    let trust = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}"#;
    let (status, _) = aws_query(
        base,
        &base_creds,
        "iam",
        &[
            ("Action", "CreateRole"),
            ("Version", "2010-05-08"),
            ("RoleName", role),
            ("AssumeRolePolicyDocument", trust),
        ],
    )
    .await;
    assert_eq!(status, 200, "CreateRole on Floci");
}

#[tokio::test(flavor = "multi_thread")]
async fn aws_floci_issues_scoped_credentials() {
    let Some(floci) = floci_or_skip("aws_floci_issues_scoped_credentials").await else {
        return;
    };
    let role = format!(
        "ls-gw-{}",
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    floci_create_role(&floci, &role).await;
    let b = binding(VEND, &role, true);
    let mut sc = s3_scope();
    sc.max_duration_secs = Some(1200);
    let h = Harness::start(
        vec![b.clone(), binding(NO_VEND, "nv", false)],
        vec![grant(VEND, "delegate", Some(sc.clone()))],
        Some(format!("{floci}/")),
        MemoryAudit::default(),
    );
    let (status, body) = h
        .post(json!({
            "secret_id": VEND,
            "duration_secs": 3600,
            "policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
        }))
        .await;
    assert_eq!(status, StatusCode::OK, "{}", slug(&body));
    assert_no_base(&body);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["Version"], 1);
    let key = v["AccessKeyId"].as_str().unwrap().to_owned();
    assert!(key.starts_with("ASIA"), "temporary key id");
    let exp = OffsetDateTime::parse(
        v["Expiration"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let left = (exp - OffsetDateTime::now_utc()).whole_seconds();
    assert!(
        (1100..=1260).contains(&left),
        "clamped to the grant's 1200 s: {left}"
    );

    // The exact session policy sent to STS is asserted from the captured request in
    // `aws_duration_floor_is_400_and_cap_is_clamped` (no Floci endpoint exposing it was found), and
    // Floci's enforcement of a session policy in `tests/e2e/tests/aws_sts_floci.rs`.

    // The credentials work as the assumed role.
    let creds = Credentials {
        access_key_id: key,
        secret_access_key: Zeroizing::new(v["SecretAccessKey"].as_str().unwrap().to_owned()),
        session_token: Some(Zeroizing::new(
            v["SessionToken"].as_str().unwrap().to_owned(),
        )),
    };
    assert_eq!(
        caller_arn(&floci, &creds).await,
        format!(
            "arn:aws:sts::{ACCOUNT}:assumed-role/{role}/locksmith-{}",
            AGENT.simple()
        )
    );

    let ev = h.audit.cloud_events();
    assert_eq!(ev.len(), 1);
    assert_eq!(
        (
            ev[0].kind,
            ev[0].secret_id,
            ev[0].cloud.clone(),
            ev[0].duration_secs
        ),
        (CloudEventKind::Issued, VEND, aws_cloud(), Some(1200))
    );
    assert_eq!(h.fetches(), 1, "one decrypt");
}

/// A binding that stores no key: the gateway assumes the role itself, with the cloud role's id as external id.
pub(super) fn role_binding(role: &str) -> AwsBinding {
    AwsBinding {
        sign_in: AwsSignIn::Role,
        external_id: Some("sec_cloudrole0001".to_owned()),
        ..binding(VEND, role, true)
    }
}

/// An STS that says whose account the gateway is in, and answers an assume with `reply`.
pub(super) async fn role_sts(own_account: &str, reply: ResponseTemplate) -> MockServer {
    let sts = MockServer::start().await;
    let identity = format!(
        "<GetCallerIdentityResponse><GetCallerIdentityResult><Account>{own_account}</Account>\
         </GetCallerIdentityResult></GetCallerIdentityResponse>"
    );
    for (action, reply) in [
        (
            "Action=GetCallerIdentity",
            ResponseTemplate::new(200).set_body_string(identity),
        ),
        ("Action=AssumeRole", reply),
    ] {
        Mock::given(method("POST"))
            .and(wiremock::matchers::body_string_contains(action))
            .respond_with(reply)
            .mount(&sts)
            .await;
    }
    sts
}

/// The assumes the STS was asked for.
pub(super) async fn assumes(sts: &MockServer) -> Vec<std::collections::HashMap<String, String>> {
    let reqs = sts.received_requests().await.unwrap();
    reqs.iter()
        .map(|r| {
            url::form_urlencoded::parse(&r.body)
                .into_owned()
                .collect::<std::collections::HashMap<_, _>>()
        })
        .filter(|f| f["Action"] == "AssumeRole")
        .collect()
}

#[tokio::test]
async fn a_cloud_role_is_assumed_with_the_gateways_identity_and_no_stored_key() {
    let sts = role_sts("111122223333", sts_ok(MOCK_SECRET)).await;
    let h = Harness::start(
        vec![role_binding("agents")],
        vec![grant(VEND, "delegate", Some(s3_scope()))],
        Some(format!("{}/", sts.uri())),
        MemoryAudit::default(),
    );
    let (status, body) = h.post(json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let answer: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(answer["AccessKeyId"], MOCK_KEY);
    assert_eq!(answer["SessionToken"], MOCK_TOKEN);
    assert!(!body.contains(IDENTITY_KEY_ID) && !body.contains(IDENTITY_SECRET));
    assert_eq!(h.fetches(), 0, "nothing is decrypted");
    let asked = assumes(&sts).await;
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0]["ExternalId"], "sec_cloudrole0001");
    assert_eq!(
        asked[0]["RoleSessionName"],
        format!("locksmith-{}", AGENT.simple())
    );
    assert!(asked[0]["Policy"].contains("s3:GetObject"));
    assert_eq!(h.audit.cloud_events().len(), 1);
}

#[tokio::test]
async fn a_cloud_role_is_not_assumed_for_a_call_that_is_refused() {
    let sts = role_sts("111122223333", sts_ok(MOCK_SECRET)).await;
    let off = AwsBinding {
        vend: false,
        ..role_binding("agents")
    };
    for (binding, grants, why) in [
        (
            off,
            vec![grant(VEND, "delegate", Some(s3_scope()))],
            "vend_disabled",
        ),
        (role_binding("agents"), Vec::new(), "no_grant"),
        (
            role_binding("agents"),
            vec![grant(VEND, "relay", Some(s3_scope()))],
            "no_grant",
        ),
    ] {
        let h = Harness::start(
            vec![binding],
            grants,
            Some(format!("{}/", sts.uri())),
            MemoryAudit::default(),
        );
        let (status, body) = h.post(json!({})).await;
        assert_eq!((status, slug(&body).as_str()), (StatusCode::FORBIDDEN, why));
    }
    assert_eq!(sts_calls(&sts).await, 0, "AWS is not asked");
}

#[tokio::test]
async fn a_role_aws_refuses_or_of_the_gateways_own_account_gives_nothing() {
    let refused = ResponseTemplate::new(403).set_body_string(
        "<ErrorResponse><Error><Code>AccessDenied</Code><Message>not trusted</Message></Error></ErrorResponse>",
    );
    for (own, reply, why, asked) in [
        ("111122223333", refused, "role_refused", 1),
        (
            "111122223333",
            ResponseTemplate::new(503),
            "sts_unreachable",
            1,
        ),
        // Locksmith's own account: not even asked.
        (ACCOUNT, sts_ok(MOCK_SECRET), "role_refused", 0),
        // An STS that hands back the gateway's own secret.
        ("111122223333", sts_ok(IDENTITY_SECRET), "role_refused", 1),
    ] {
        let sts = role_sts(own, reply).await;
        let h = Harness::start(
            vec![role_binding("agents")],
            vec![grant(VEND, "delegate", Some(s3_scope()))],
            Some(format!("{}/", sts.uri())),
            MemoryAudit::default(),
        );
        let (status, body) = h.post(json!({})).await;
        assert_eq!(
            (status, slug(&body).as_str()),
            (StatusCode::BAD_GATEWAY, why)
        );
        assert!(!body.contains("not trusted") && !body.contains(IDENTITY_SECRET));
        assert_eq!(assumes(&sts).await.len(), asked);
    }
    // A gateway with no AWS identity.
    let h = Harness::start(
        vec![role_binding("agents")],
        vec![grant(VEND, "delegate", Some(s3_scope()))],
        None,
        MemoryAudit::default(),
    );
    let (_, body) = h.post(json!({})).await;
    assert_eq!(slug(&body), "aws_identity_missing");
}

#[test]
fn a_cloud_role_without_its_external_id_is_not_a_binding() {
    let mut b = role_binding("agents");
    assert_eq!(b.validate(), Ok(()));
    b.external_id = None;
    assert_eq!(b.validate(), Err("aws_binding.external_id"));
}
