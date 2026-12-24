//! AWS calls the gateway signs for an agent (`/v1/relay` with an AWS binding). The STS and the AWS service are stubs, so
//! what each is sent can be read, and the signature is checked the way AWS does.

use super::*;
use crate::audit::EventKind;
use crate::aws_calls::scope;

const TABLE: &str = "https://dynamodb.us-east-1.amazonaws.com/";

/// An AWS service that answers every call with `body`.
async fn service(body: &str) -> MockServer {
    let aws = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .mount(&aws)
        .await;
    aws
}

fn relayed(sts: &MockServer, aws: &MockServer, binding: AwsBinding, grant: Grant) -> Harness {
    Harness::start_calling(
        vec![binding],
        vec![grant],
        Some(format!("{}/", sts.uri())),
        Some(aws.uri()),
        MemoryAudit::default(),
    )
}

/// `call` with the bound secret through `/v1/relay`.
async fn relay(h: &Harness, call: Value) -> (StatusCode, Value) {
    let mut call = call;
    call["secret_id"] = json!(VEND);
    let (status, body) = h.send("/v1/relay", Some(&h.token), call).await;
    (status, serde_json::from_str(&body).unwrap())
}

/// The calls the service got, each checked against its own signature.
async fn signed(aws: &MockServer) -> Vec<(wiremock::Request, sigv4::AuthHeader)> {
    let calls = aws.received_requests().await.unwrap();
    calls
        .into_iter()
        .map(|r| {
            let text = |v: &axum::http::HeaderValue| v.to_str().unwrap().to_owned();
            let auth = sigv4::parse_authorization(&text(&r.headers["authorization"])).unwrap();
            let req = sigv4::Request {
                method: r.method.to_string(),
                path: r.url.path().to_owned(),
                query: r.url.query().unwrap_or("").to_owned(),
                headers: r
                    .headers
                    .iter()
                    .map(|(k, v)| (k.to_string(), text(v)))
                    .collect(),
                payload_hash: sigv4::hex_sha256(&r.body),
            };
            assert_eq!(text(&r.headers["x-amz-content-sha256"]), req.payload_hash);
            sigv4::verify(&req, &auth, MOCK_SECRET, SystemTime::now()).unwrap();
            (r, auth)
        })
        .collect()
}

#[tokio::test]
async fn a_call_is_signed_for_the_agent_and_no_aws_credential_comes_back() {
    let sts = role_sts("111122223333", sts_ok(MOCK_SECRET)).await;
    let echo = format!("key {MOCK_KEY} secret {MOCK_SECRET} token {MOCK_TOKEN} end");
    let aws = service(&echo).await;
    let off = AwsBinding {
        vend: false,
        ..role_binding("agents")
    };
    let h = relayed(&sts, &aws, off, grant(VEND, "relay", None));
    let call = json!({
        "method": "POST",
        "url": TABLE,
        "headers": [
            ["X-Amz-Target", "DynamoDB_20120810.GetItem"],
            ["Content-Type", "application/x-amz-json-1.0"],
            ["Authorization", "AWS4-HMAC-SHA256 the-agents-own"],
            ["X-Amz-Date", "20200101T000000Z"],
            ["X-Amz-Security-Token", "the-agents-own"],
        ],
        "body": "{\"TableName\":\"t\"}",
    });
    for _ in 0..2 {
        let (status, answer) = relay(&h, call.clone()).await;
        assert_eq!(
            (status, &answer["status"]),
            (StatusCode::OK, &json!(200)),
            "{answer}"
        );
        let text = answer.to_string();
        assert!(
            text.contains("[REDACTED:SECRET]") && text.contains("end"),
            "{text}"
        );
        for secret in [MOCK_KEY, MOCK_SECRET, MOCK_TOKEN, IDENTITY_SECRET] {
            assert!(!text.contains(secret));
        }
    }

    let calls = signed(&aws).await;
    assert_eq!(calls.len(), 2);
    let (sent, auth) = &calls[0];
    assert_eq!(auth.access_key_id, MOCK_KEY);
    assert_eq!(
        (auth.scope.service.as_str(), auth.scope.region.as_str()),
        ("dynamodb", REGION)
    );
    assert!(auth.signed_headers.iter().any(|h| h == "x-amz-target"));
    assert_eq!(sent.headers["x-amz-security-token"], MOCK_TOKEN);
    assert_eq!(sent.headers.get_all("x-amz-date").iter().count(), 1);

    // One session for both calls, made with no stored key, that cannot make further credentials.
    let asked = assumes(&sts).await;
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0]["ExternalId"], "sec_cloudrole0001");
    assert_eq!(
        asked[0]["RoleSessionName"],
        format!("locksmith-{}", AGENT.simple())
    );
    let policy: Value = serde_json::from_str(&asked[0]["Policy"]).unwrap();
    let denied = policy["Statement"][1]["Action"].to_string();
    assert_eq!(policy["Statement"][1]["Effect"], "Deny");
    assert!(denied.contains("sts:AssumeRole") && denied.contains("iam:CreateAccessKey"));
    assert_eq!(h.fetches(), 0, "nothing is decrypted");

    let events = h.audit.events();
    assert_eq!(events.len(), 4);
    assert_eq!(events[0].kind, EventKind::Attempt);
    assert_eq!(
        events[0].host.as_deref(),
        Some("dynamodb.us-east-1.amazonaws.com")
    );
    assert_eq!(events[0].version, 0, "a cloud role has no version");
    assert_eq!(events[1].kind, EventKind::Outcome(Outcome::Ok));
}

#[tokio::test]
async fn a_stored_key_signs_through_its_role_and_never_leaves() {
    let sts = mock_sts(sts_ok(MOCK_SECRET)).await;
    let aws = service("<ok/>").await;
    let h = relayed(
        &sts,
        &aws,
        binding(VEND, "r", false),
        grant(VEND, "relay", None),
    );
    let url = "https://app-bucket.s3.us-east-1.amazonaws.com/a%20b/c.txt?list-type=2&prefix=x%2Fy";
    // The binding names the version, whatever the agent says.
    let (status, answer) = relay(&h, json!({"method": "GET", "url": url, "version": 7})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_no_base(&answer.to_string());
    let calls = signed(&aws).await;
    assert_eq!(calls[0].1.scope.service, "s3");
    assert_eq!(calls[0].0.url.path(), "/a%20b/c.txt");
    assert_eq!(h.fetches(), 1);
    assert_eq!(h.audit.events()[0].version, 1);

    let (_, grants) = h.get("/v1/grants").await;
    let grants: Value = serde_json::from_str(&grants).unwrap();
    assert_eq!(
        grants["grants"][0]["allowed_origin"],
        "https://*.amazonaws.com"
    );
    assert_eq!(grants["grants"][0]["current_version"], 1);
}

#[tokio::test]
async fn a_refused_call_starts_no_session_and_reaches_no_one() {
    let sts = role_sts("111122223333", sts_ok(MOCK_SECRET)).await;
    let aws = service("never").await;
    let relay_grant = || grant(VEND, "relay", None);
    let ended = Grant {
        expires_at: Some(OffsetDateTime::now_utc() - time::Duration::seconds(1)),
        ..relay_grant()
    };
    for (grant, url, why) in [
        (relay_grant(), "https://example.com/", "denied"),
        (
            relay_grant(),
            "http://dynamodb.us-east-1.amazonaws.com/",
            "denied",
        ),
        (
            relay_grant(),
            "https://dynamodb.us-east-1.amazonaws.com:8443/",
            "denied",
        ),
        (
            relay_grant(),
            "https://x1.execute-api.us-east-1.amazonaws.com/",
            "denied",
        ),
        (
            relay_grant(),
            "https://dynamodb.cn-north-1.amazonaws.com.cn/",
            "denied",
        ),
        (ended, TABLE, "no_grant"),
        // Credentials may be handed out, which says nothing of calls through the gateway.
        (grant(VEND, "delegate", Some(s3_scope())), TABLE, "no_grant"),
    ] {
        let h = relayed(&sts, &aws, role_binding("agents"), grant);
        let (status, answer) = relay(&h, json!({"method": "POST", "url": url})).await;
        assert_eq!(
            (status, &answer["error"]),
            (StatusCode::FORBIDDEN, &json!(why)),
            "{url}"
        );
        if why == "denied" {
            assert!(answer["message"].as_str().unwrap().contains("AWS service"));
        }
    }
    assert_eq!(sts_calls(&sts).await, 0);
    assert!(aws.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn limits_that_allow_reads_see_an_action_named_in_a_read() {
    let sts = role_sts("111122223333", sts_ok(MOCK_SECRET)).await;
    let aws = service("ok").await;
    let mut reads = grant(VEND, "relay", None);
    reads.limits = vec![
        serde_json::from_value(
            json!({"v": 1, "rules": [{"effect": "allow", "methods": ["GET", "HEAD"]}]}),
        )
        .unwrap(),
    ];
    let h = relayed(&sts, &aws, role_binding("agents"), reads);
    let ec2 = "https://ec2.us-east-1.amazonaws.com/";
    for call in [
        json!({"method": "GET", "url": format!("{ec2}?Action=TerminateInstances&InstanceId.1=i-1")}),
        json!({"method": "GET", "url": format!("{ec2}?%61ction=TerminateInstances")}),
        json!({"method": "GET", "url": ec2, "body": "Action=TerminateInstances"}),
        json!({"method": "GET", "url": TABLE, "headers": [["x-amz-target", "DynamoDB_20120810.DeleteTable"]]}),
        json!({"method": "POST", "url": ec2, "body": "Action=TerminateInstances"}),
    ] {
        let (status, answer) = relay(&h, call.clone()).await;
        assert_eq!(
            (status, &answer["error"]),
            (StatusCode::FORBIDDEN, &json!("limit_denied")),
            "{call}"
        );
    }
    assert!(aws.received_requests().await.unwrap().is_empty());
    let read = json!({"method": "GET", "url": "https://app-bucket.s3.us-east-1.amazonaws.com/k"});
    assert_eq!(relay(&h, read).await.0, StatusCode::OK);

    // An agent with no limits may write its reads this way.
    let h = relayed(
        &sts,
        &aws,
        role_binding("agents"),
        grant(VEND, "relay", None),
    );
    let read = json!({"method": "GET", "url": format!("{ec2}?Action=DescribeInstances")});
    assert_eq!(relay(&h, read).await.0, StatusCode::OK);
}

#[tokio::test]
async fn a_role_that_does_not_trust_the_gateway_says_what_to_check() {
    let refused = ResponseTemplate::new(403).set_body_string(
        "<ErrorResponse><Error><Code>AccessDenied</Code><Message>not trusted</Message></Error></ErrorResponse>",
    );
    let sts = role_sts("111122223333", refused).await;
    let aws = service("never").await;
    let h = relayed(
        &sts,
        &aws,
        role_binding("agents"),
        grant(VEND, "relay", None),
    );
    let (status, answer) = relay(&h, json!({"method": "POST", "url": TABLE})).await;
    assert_eq!(
        (status, &answer["error"]),
        (StatusCode::BAD_GATEWAY, &json!("role_refused"))
    );
    assert!(answer["message"].as_str().unwrap().contains("external ID"));
    assert!(!answer.to_string().contains("not trusted"));
    assert!(aws.received_requests().await.unwrap().is_empty());
}

/// Like S3's `SignatureDoesNotMatch`: the answer repeats the `authorization` header and the signature alone.
struct RepeatsTheSignature;

impl wiremock::Respond for RepeatsTheSignature {
    fn respond(&self, r: &wiremock::Request) -> ResponseTemplate {
        let sent = r.headers["authorization"].to_str().unwrap();
        let alone = sent.rsplit_once('=').unwrap().1;
        ResponseTemplate::new(403).set_body_string(format!(
            "<Header>{sent}</Header><SignatureProvided>{alone}</SignatureProvided>end"
        ))
    }
}

#[tokio::test]
async fn an_answer_that_repeats_the_signature_comes_back_without_it() {
    let sts = role_sts("111122223333", sts_ok(MOCK_SECRET)).await;
    let aws = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(RepeatsTheSignature)
        .mount(&aws)
        .await;
    let h = relayed(
        &sts,
        &aws,
        role_binding("agents"),
        grant(VEND, "relay", None),
    );
    let (status, answer) = relay(&h, json!({"method": "POST", "url": TABLE})).await;
    assert_eq!((status, &answer["status"]), (StatusCode::OK, &json!(403)));
    let (sent, auth) = &signed(&aws).await[0];
    let text = answer.to_string();
    assert!(text.contains("end"), "{text}");
    assert!(!text.contains(&auth.signature) && !text.contains("SignedHeaders"));
    assert!(!text.contains(sent.headers["authorization"].to_str().unwrap()));
}

#[tokio::test]
async fn a_stored_key_aws_refuses_is_a_refusal_and_any_other_answer_a_failure() {
    let code = |status: u16, code: &str| {
        ResponseTemplate::new(status).set_body_string(format!(
            "<ErrorResponse><Error><Code>{code}</Code><Message>request failed</Message></Error></ErrorResponse>"
        ))
    };
    for (reply, slug) in [
        (code(403, "InvalidClientTokenId"), "aws_key_refused"),
        (code(403, "AccessDenied"), "aws_key_refused"),
        (code(400, "PackedPolicyTooLarge"), "sts_error"),
    ] {
        let sts = mock_sts(reply).await;
        let aws = service("never").await;
        let h = relayed(
            &sts,
            &aws,
            binding(VEND, "r", true),
            grant(VEND, "relay", None),
        );
        let (status, answer) = relay(&h, json!({"method": "POST", "url": TABLE})).await;
        assert_eq!(
            (status, &answer["error"]),
            (StatusCode::BAD_GATEWAY, &json!(slug))
        );
        assert!(aws.received_requests().await.unwrap().is_empty());
    }
}

#[test]
fn a_us_government_role_signs_only_for_its_own_partition() {
    let role = |partition: &str| AwsBinding {
        role_arn: format!("arn:{partition}:iam::{ACCOUNT}:role/r"),
        ..role_binding("r")
    };
    let at =
        |region: &str| url::Url::parse(&format!("https://sqs.{region}.amazonaws.com/")).unwrap();
    assert!(scope(&role("aws-us-gov"), &at("us-gov-west-1")).is_some());
    assert!(scope(&role("aws-us-gov"), &at("us-west-1")).is_none());
    assert!(scope(&role("aws"), &at("us-gov-west-1")).is_none());
}
