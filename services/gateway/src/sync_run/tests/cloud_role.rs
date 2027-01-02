//! Signing in with a cloud role.

use super::*;

/// The gateway's own AWS keys, for the `aws-role` tests.
struct GatewayKeys;

impl crate::aws_role::Env for GatewayKeys {
    fn var(&self, name: &str) -> Option<String> {
        match name {
            "AWS_ACCESS_KEY_ID" => Some("AKIDGATEWAY".into()),
            "AWS_SECRET_ACCESS_KEY" => Some("gateway-secret".into()),
            _ => None,
        }
    }
    fn file(&self, _: &str) -> Option<String> {
        None
    }
}

/// Runs a check whose sign-in is an assumed role, with STS answered on `server` at `/sts/`.
async fn role_check(server: &MockServer, org_public_id: &str) -> serde_json::Value {
    let spec = serde_json::json!({
        "check_id": CHECK,
        "org_public_id": org_public_id,
        "provider": "fake",
        "auth_method": "aws-role",
        "config": { "url": server.uri(), "region": "eu-west-1" },
        "credentials": [{ "field": "role_arn", "text": "arn:aws:iam::123456789012:role/locksmith" }],
        "scope": { "app": "web" },
    });
    sts_check(server, spec).await
}

/// The check of the AWS role behind a cloud role.
async fn agent_role_check(
    server: &MockServer,
    role_arn: &str,
    external_id: &str,
) -> serde_json::Value {
    let spec = serde_json::json!({
        "check_id": CHECK,
        "org_public_id": "org_7Hq2Lm",
        "provider": ls_providers::AGENT_AWS_ROLE,
        "auth_method": "role",
        "config": { "role_arn": role_arn, "region": "eu-west-1", "external_id": external_id },
    });
    sts_check(server, spec).await
}

async fn sts_check(server: &MockServer, spec: serde_json::Value) -> serde_json::Value {
    let uri = server.uri();
    Mock::given(method("GET"))
        .and(path(format!("/internal/v1/integration-checks/{CHECK}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(spec))
        .mount(server)
        .await;
    Mock::given(method("POST"))
            .and(path("/sts/"))
            .and(wiremock::matchers::body_string_contains("Action=GetCallerIdentity"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<GetCallerIdentityResponse><GetCallerIdentityResult>\
                 <Account>111122223333</Account></GetCallerIdentityResult></GetCallerIdentityResponse>",
            ))
            .mount(server)
            .await;
    Mock::given(method("POST"))
            .and(path("/sts/"))
            .and(wiremock::matchers::body_string_contains("Action=AssumeRole"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<AssumeRoleResponse><AssumeRoleResult><Credentials>\
                 <AccessKeyId>ASIATEMP</AccessKeyId><SecretAccessKey>temp-secret</SecretAccessKey>\
                 <SessionToken>temp-token</SessionToken><Expiration>2030-01-01T00:00:00Z</Expiration>\
                 </Credentials></AssumeRoleResult></AssumeRoleResponse>",
            ))
            .mount(server)
            .await;
    Mock::given(path_regex("^/apps/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "items": [] })))
        .mount(server)
        .await;
    let cp = testkit::control_plane(&uri);
    let mut state = SyncState::new(
        cp,
        Arc::new(testkit::FakeKms {
            dek: None,
            calls: Default::default(),
        }),
        None,
    )
    .with_aws_trust(crate::aws_role::AwsTrust {
        sts_endpoint: Some(format!("{uri}/sts/")),
        env: Arc::new(GatewayKeys),
        own_account: Default::default(),
    });
    state.manifests = Arc::new(|_: &str| Some(manifest_of(false)));
    state.local_test_provider = true;
    let resp = router(state)
        .oneshot(
            Request::post(format!("/internal/v1/integration-checks/{CHECK}/run"))
                .header("x-locksmith-org", ORG.to_string())
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&body).unwrap()
}

fn sts_calls(reqs: &[wiremock::Request]) -> Vec<std::collections::HashMap<String, String>> {
    reqs.iter()
        .filter(|r| {
            r.url.path() == "/sts/"
                && String::from_utf8_lossy(&r.body).contains("Action=AssumeRole")
        })
        .map(|r| url::form_urlencoded::parse(&r.body).into_owned().collect())
        .collect()
}

#[tokio::test]
async fn an_assumed_role_uses_the_run_s_workspace_as_its_external_id() {
    let server = MockServer::start().await;
    let r = role_check(&server, "org_7Hq2Lm").await;
    let calls = sts_calls(&server.received_requests().await.unwrap());
    assert_eq!(calls.len(), 1, "{r}");
    assert_eq!(
        calls[0]["RoleArn"],
        "arn:aws:iam::123456789012:role/locksmith"
    );
    assert_eq!(calls[0]["ExternalId"], "org_7Hq2Lm");
    assert_eq!(calls[0]["RoleSessionName"], crate::aws_role::SESSION_NAME);
}

#[tokio::test]
async fn a_cloud_role_is_tried_with_its_own_external_id_and_a_session_that_can_do_nothing() {
    let server = MockServer::start().await;
    let r = agent_role_check(&server, "arn:aws:iam::123456789012:role/deploy", "sec_9Zk4").await;
    assert_eq!(r, serde_json::json!({ "check_id": CHECK }));
    let calls = sts_calls(&server.received_requests().await.unwrap());
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0]["ExternalId"], "sec_9Zk4");
    assert_eq!(calls[0]["RoleSessionName"], "locksmith-test");
    assert_eq!(calls[0]["Policy"], crate::aws_role::DENY_ALL);
}

#[tokio::test]
async fn a_cloud_role_is_not_tried_in_the_gateway_s_account_or_without_an_external_id() {
    for (arn, external_id, reason) in [
        ("arn:aws:iam::111122223333:role/ours", "sec_9Zk4", "invalid"),
        ("arn:aws:iam::123456789012:role/deploy", "", "spec"),
    ] {
        let server = MockServer::start().await;
        let r = agent_role_check(&server, arn, external_id).await;
        assert_eq!(r["error"], reason);
        assert!(sts_calls(&server.received_requests().await.unwrap()).is_empty());
    }
}

#[tokio::test]
async fn an_assumed_role_with_no_workspace_is_refused_before_sts() {
    let server = MockServer::start().await;
    let r = role_check(&server, "").await;
    assert_eq!(r["error"], "spec");
    assert!(sts_calls(&server.received_requests().await.unwrap()).is_empty());
}

#[tokio::test]
async fn a_cloud_role_signs_in_to_google_once_and_says_what_failed() {
    const PROVIDER: &str =
        "projects/123/locations/global/workloadIdentityPools/agents/providers/locksmith";
    let account = "reports@acme-prod.iam.gserviceaccount.com";
    let refused = || {
        ResponseTemplate::new(403)
            .set_body_json(serde_json::json!({ "error": "unauthorized_client" }))
    };
    let token = |field: &str| {
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            field: "a-google-token-0123", "expires_in": 3600, "expireTime": "2030-01-01T00:00:00Z",
        }))
    };
    for (issuer, provider, sts, as_account, error) in [
        (
            true,
            PROVIDER,
            token("access_token"),
            token("accessToken"),
            None,
        ),
        (
            true,
            PROVIDER,
            refused(),
            token("accessToken"),
            Some("auth"),
        ),
        (
            true,
            PROVIDER,
            token("access_token"),
            refused(),
            Some("account"),
        ),
        (
            true,
            "projects/acme",
            token("access_token"),
            token("accessToken"),
            Some("spec"),
        ),
        (
            false,
            PROVIDER,
            token("access_token"),
            token("accessToken"),
            Some("not_configured"),
        ),
    ] {
        let server = MockServer::start().await;
        let uri = server.uri();
        Mock::given(method("GET"))
                .and(path(format!("/internal/v1/integration-checks/{CHECK}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "check_id": CHECK,
                    "org_public_id": "org_7Hq2Lm",
                    "provider": ls_providers::AGENT_GCP_ACCESS,
                    "auth_method": "role",
                    "config": { "provider": provider, "service_account": account, "subject": "sec_9Zk4" },
                })))
                .mount(&server)
                .await;
        Mock::given(path("/sts"))
            .respond_with(sts)
            .mount(&server)
            .await;
        Mock::given(path_regex("generateAccessToken$"))
            .respond_with(as_account)
            .mount(&server)
            .await;
        let cp = testkit::control_plane(&uri);
        let kms = testkit::FakeKms {
            dek: None,
            calls: Default::default(),
        };
        let access = issuer.then(|| {
            let http = crate::http_client::build(
                std::time::Duration::from_secs(5),
                std::time::Duration::from_secs(5),
                None,
            );
            crate::gcp_calls::GcpAccess::new(
                Arc::new(crate::workload_issuer::tests::issuer()),
                http.unwrap(),
                crate::gcp_key::GoogleEndpoints {
                    sts_url: format!("{uri}/sts"),
                    iam_credentials: uri.clone(),
                    ..Default::default()
                },
            )
        });
        let state = SyncState::new(cp, Arc::new(kms), None).with_gcp_access(access);
        let resp = router(state)
            .oneshot(
                Request::post(format!("/internal/v1/integration-checks/{CHECK}/run"))
                    .header("x-locksmith-org", ORG.to_string())
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 16)
            .await
            .unwrap();
        let r: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(r["error"].as_str(), error, "{r}");
        assert!(!r.to_string().contains("a-google-token"));
    }
}

/// Runs a check that signs in as `account` without a key, for the workspace `org_public_id`. Google (the metadata
/// server, the IAM Credentials API and Secret Manager) is answered on `server`.
async fn impersonation_check(
    server: &MockServer,
    org_public_id: &str,
    account: &str,
) -> serde_json::Value {
    let uri = server.uri();
    Mock::given(method("GET"))
        .and(path(format!("/internal/v1/integration-checks/{CHECK}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "check_id": CHECK,
            "org_public_id": org_public_id,
            "provider": "gcp-secret-manager",
            "auth_method": crate::gcp_trust::METHOD,
            "config": {},
            "credentials": [{ "field": crate::gcp_trust::FIELD, "text": account }],
            "scope": { "project_id": "acme-production" },
        })))
        .mount(server)
        .await;
    Mock::given(path(
        "/computeMetadata/v1/instance/service-accounts/default/token",
    ))
    .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
        "access_token": "own-token", "expires_in": 3599
    })))
    .mount(server)
    .await;
    Mock::given(method("POST"))
        .and(path(format!(
            "/v1/projects/-/serviceAccounts/{account}:generateAccessToken"
        )))
        .and(header("authorization", "Bearer own-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "accessToken": "customer-token"
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/acme-production/secrets"))
        .and(header("authorization", "Bearer customer-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .mount(server)
        .await;
    let text = ls_providers::registry::BUILTIN
        .iter()
        .find(|(id, _)| *id == "gcp-secret-manager")
        .unwrap()
        .1
        .replace("https://secretmanager.googleapis.com", &uri)
        .replace("*.rep.googleapis.com", "127.0.0.1");
    let manifest = Arc::new(Manifest::parse(&text).unwrap());
    let cp = testkit::control_plane(&uri);
    let mut state = SyncState::new(
        cp,
        Arc::new(testkit::FakeKms {
            dek: None,
            calls: Default::default(),
        }),
        None,
    );
    // `GatewayKeys` has no Google credentials, so the gateway's identity is the metadata server's.
    state.gcp_trust = crate::gcp_trust::GcpTrust::new(
        Arc::new(GatewayKeys),
        crate::gcp_key::GoogleEndpoints {
            iam_credentials: uri.clone(),
            metadata: uri,
            ..Default::default()
        },
    );
    state.manifests = Arc::new(move |_: &str| Some(manifest.clone()));
    state.local_test_provider = true;
    let resp = router(state)
        .oneshot(
            Request::post(format!("/internal/v1/integration-checks/{CHECK}/run"))
                .header("x-locksmith-org", ORG.to_string())
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn a_google_account_signs_in_only_for_the_run_s_own_workspace() {
    let account = format!(
        "locksmith-{}@acme-production.iam.gserviceaccount.com",
        ls_providers::gcp::account_suffix("org_7Hq2Lm")
    );
    let server = MockServer::start().await;
    let r = impersonation_check(&server, "org_7Hq2Lm", &account).await;
    assert_eq!(r, serde_json::json!({ "check_id": CHECK }));

    // The same account in another workspace's connection, or in a run that names no workspace.
    for org in ["org_other", ""] {
        let server = MockServer::start().await;
        let r = impersonation_check(&server, org, &account).await;
        assert!(r["error"].is_string(), "{r}");
        let google = server.received_requests().await.unwrap();
        assert!(
            google
                .iter()
                .all(|q| q.url.path().starts_with("/internal/")),
            "Google was asked"
        );
    }
}
