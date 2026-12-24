//! The IAM role sign-in of AWS connections (slice S5b): the console reads what a customer's role trusts. The external
//! id is the workspace's public id, the same value the gateway sends when it assumes the role.

mod common;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::api::aws_role::AwsTrustSetup;
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::db::sql;
use ls_control_plane::integration_check::{CheckError, CheckFuture, IntegrationCheck, Outcome};
use serde_json::{Value, json};
use uuid::Uuid;

const PRINCIPAL: &str = "arn:aws:iam::111122223333:role/locksmith-gateway";

#[tokio::test]
async fn a_member_reads_the_principal_their_workspace_id_and_the_template() {
    let w = World::start_with(|s| {
        s.with_aws_trust(AwsTrustSetup {
            principal: Some(PRINCIPAL.into()),
            template_url: Some("https://t.s3.amazonaws.com/role.yaml".into()),
        })
    })
    .await;
    let created = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": "aws-role" }))
        .await
        .expect(StatusCode::CREATED);
    let public = created.body["id"].as_str().unwrap().to_owned();
    let org = w.internal_id(&public).await;

    let r = w
        .anonymous()
        .dev(org)
        .get("/v1/integrations/aws-role")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["available"], true);
    assert_eq!(r.body["principal"], PRINCIPAL);
    assert_eq!(r.body["external_id"], public.as_str());
    assert!(public.starts_with("org_"));
    assert_eq!(
        r.body["template_url"],
        "https://t.s3.amazonaws.com/role.yaml"
    );
    assert!(
        r.body["template"]
            .as_str()
            .unwrap()
            .contains("sts:ExternalId: !Ref ExternalId")
    );
}

#[tokio::test]
async fn without_a_gateway_identity_the_role_sign_in_is_not_available() {
    let w = World::start().await;
    let created = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": "aws-none" }))
        .await
        .expect(StatusCode::CREATED);
    let org = w.internal_id(created.body["id"].as_str().unwrap()).await;
    let r = w
        .anonymous()
        .dev(org)
        .get("/v1/integrations/aws-role")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["available"], false);
    assert!(r.body.get("principal").is_none());
    assert!(r.body.get("template_url").is_none());
}

const TOKEN: &str = "test-only-gateway-service-token-0123456789";

/// The gateway assumes the customer's role with its own identity (KC-1): the secret has no value, only its project's
/// admins make one, and its own id is the external id of its role.
#[tokio::test]
async fn a_cloud_role_has_no_value_and_its_own_external_id() {
    let w = World::start_with(|s| {
        s.with_service_token(ServiceToken::new(TOKEN.into()))
            .with_aws_trust(AwsTrustSetup {
                principal: Some(PRINCIPAL.into()),
                template_url: None,
            })
    })
    .await;
    let created = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": "cloud-role" }))
        .await
        .expect(StatusCode::CREATED);
    let org = w.internal_id(created.body["id"].as_str().unwrap()).await;
    let (place, key) = {
        let mut m = w.pg.make(org).await;
        let at = m.place("p", "e").await;
        (at, m.secret(at.env, "key").await)
    };
    let me = || w.anonymous().dev(org);
    let secrets = format!(
        "/v1/projects/{}/environments/{}/secrets",
        place.project, place.env
    );
    let role = me()
        .post(
            &secrets,
            json!({ "name": "AWS_DEPLOY", "cloud_role": true }),
        )
        .await
        .expect(StatusCode::CREATED)
        .body;
    assert_eq!(role["cloud_role"], true, "{role}");
    assert_eq!(role["dynamic"], false);
    let id = role["id"].as_str().unwrap().to_owned();
    let one = format!("{secrets}/{id}");

    let setup = me()
        .get(&format!("{one}/aws-role"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(setup["principal"], PRINCIPAL);
    let internal = w.internal_id(&id).await;
    let external = w.public_id("secrets", internal).await;
    // Tests read public ids as uuids: a client gets `external`, the text the gateway sends (below).
    assert_eq!(setup["external_id"], id.as_str(), "{setup}");
    assert!(setup["template"].as_str().unwrap().contains("ExternalId"));
    // A secret with a value has no role behind it.
    me().get(&format!("{secrets}/{key}/aws-role"))
        .await
        .expect(StatusCode::NOT_FOUND);

    // It stays what it is.
    let mut admin = w.pg.admin().await;
    let turned = sql::query("UPDATE secrets SET kind = 'standard' WHERE id = $1")
        .bind(internal)
        .execute(&mut admin)
        .await;
    assert!(turned.unwrap_err().to_string().contains("stays one"));

    // Only AWS with `sign_in: role` can use it, and a role sign-in uses nothing else.
    let bind = async |kind: &str, spec: Value| {
        me().post(
            "/v1/gateway-bindings",
            json!({ "kind": kind, "name": spec["sign_in"].as_str().unwrap_or("other"), "spec": spec }),
        )
        .await
    };
    let aws = |secret: &str, more: Value| {
        let mut spec = json!({
            "secret_id": secret, "role_arn": "arn:aws:iam::123456789012:role/deploy", "region": "us-east-1",
        });
        spec.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        spec
    };
    let key = key.to_string();
    for (kind, spec) in [
        ("aws", aws(&id, json!({}))),
        ("aws", aws(&key, json!({ "sign_in": "role" }))),
        (
            "aws",
            aws(&id, json!({ "sign_in": "role", "external_id": "mine" })),
        ),
        ("aws", aws(&id, json!({ "sign_in": "role", "version": 1 }))),
        (
            "http",
            json!({ "secret_id": id, "origin": "https://api.example.com" }),
        ),
        (
            "http",
            json!({ "secret_id": key, "origin": "https://api.example.com", "auth": "basic",
                    "username": { "secret_id": id } }),
        ),
    ] {
        let r = bind(kind, spec.clone()).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{spec}: {}", r.body);
    }
    bind("aws", aws(&id, json!({ "sign_in": "role" })))
        .await
        .expect(StatusCode::CREATED);
    bind("aws", aws(&key, json!({ "sign_in": "key" })))
        .await
        .expect(StatusCode::CREATED);

    // The gateway reads the external id with the binding, and no version.
    let read = async || {
        w.anonymous()
            .header("authorization", &format!("Bearer {TOKEN}"))
            .header(common::people::ORG, &org.to_string())
            .get("/internal/v1/gateway/org-bindings")
            .await
            .expect(StatusCode::OK)
            .body
    };
    let document = read().await;
    let bound = document["aws_binding"].as_array().unwrap();
    let of = |s: &str| {
        bound
            .iter()
            .find(|b| b["secret_id"] == s)
            .unwrap_or_else(|| panic!("{s} is not in {document}"))
    };
    let internal = internal.to_string();
    assert_eq!(of(&internal)["sign_in"], "role");
    assert_eq!(of(&internal)["external_id"], external.as_str());
    assert!(of(&internal).get("version").is_none());
    // A binding that signs in with a key reads as it did before there were roles.
    assert!(of(&key).get("sign_in").is_none());
    assert!(of(&key).get("external_id").is_none());

    // The gateway refuses a role without its external id, and the whole document with it: once the cloud role is gone,
    // its binding is left out and the others stay.
    me().delete(&one).await.expect(StatusCode::NO_CONTENT);
    let left = read().await;
    let left = left["aws_binding"].as_array().unwrap();
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(left[0]["secret_id"], key.as_str());
}

/// Answers a test of a role with `next`, once, and as passed after it.
#[derive(Default)]
struct FakeGateway {
    asked: Mutex<Vec<Uuid>>,
    next: Mutex<Option<Result<Outcome, CheckError>>>,
}

impl IntegrationCheck for FakeGateway {
    fn run(&self, _: Uuid, check_id: Uuid) -> CheckFuture<'_> {
        self.asked.lock().unwrap().push(check_id);
        let next = self.next.lock().unwrap().take();
        Box::pin(async move { next.unwrap_or(Ok(Outcome::Passed)) })
    }
}

/// The gateway is told what to try by the API, the external id included, and the caller learns the account it reached
/// or what to look at.
#[tokio::test]
async fn a_cloud_role_is_tested_before_it_is_used() {
    let gateway = Arc::new(FakeGateway::default());
    let checker = gateway.clone();
    let w = World::start_with(|s| {
        s.with_service_token(ServiceToken::new(TOKEN.into()))
            .with_integration_check(checker)
    })
    .await;
    let created = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": "role-test" }))
        .await
        .expect(StatusCode::CREATED);
    let org = w.internal_id(created.body["id"].as_str().unwrap()).await;
    let (place, key) = {
        let mut m = w.pg.make(org).await;
        let at = m.place("p", "e").await;
        (at, m.secret(at.env, "key").await)
    };
    let me = || w.anonymous().dev(org);
    let secrets = format!(
        "/v1/projects/{}/environments/{}/secrets",
        place.project, place.env
    );
    let role = me()
        .post(
            &secrets,
            json!({ "name": "AWS_DEPLOY", "cloud_role": true }),
        )
        .await
        .expect(StatusCode::CREATED)
        .body;
    let id = role["id"].as_str().unwrap().to_owned();
    let external = w.public_id("secrets", w.internal_id(&id).await).await;
    let test = format!("{secrets}/{id}/aws-role/test");
    let good =
        json!({ "role_arn": "arn:aws:iam::123456789012:role/deploy", "region": "eu-west-1" });

    // Nothing is tried for a bad address, an external id of the caller's own, or a secret with a value.
    for bad in [
        json!({ "role_arn": "arn:aws:iam::123456789012:user/deploy", "region": "eu-west-1" }),
        json!({ "role_arn": "arn:aws-gov:iam::123456789012:role/deploy", "region": "eu-west-1" }),
        json!({ "role_arn": good["role_arn"], "region": "evil.example/" }),
        json!({ "role_arn": good["role_arn"], "region": "eu-west-1", "external_id": "sec_other" }),
    ] {
        me().post(&test, bad).await.expect(StatusCode::BAD_REQUEST);
    }
    me().post(&format!("{secrets}/{key}/aws-role/test"), good.clone())
        .await
        .expect(StatusCode::NOT_FOUND);
    assert!(gateway.asked.lock().unwrap().is_empty());

    let r = me().post(&test, good.clone()).await.expect(StatusCode::OK);
    assert_eq!(r.body, json!({ "account_id": "123456789012" }));

    // What the gateway reads: a check waiting for its answer is served, with the cloud role's own id.
    let check = gateway.asked.lock().unwrap()[0];
    let mut admin = w.pg.admin().await;
    sql::query("UPDATE integration_checks SET outcome = NULL WHERE id = $1")
        .bind(check)
        .execute(&mut admin)
        .await
        .unwrap();
    let served = w
        .anonymous()
        .header("authorization", &format!("Bearer {TOKEN}"))
        .header(common::people::ORG, &org.to_string())
        .get(&format!("/internal/v1/integration-checks/{check}"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(served["provider"], ls_providers::AGENT_AWS_ROLE);
    assert_eq!(
        served["config"],
        json!({ "role_arn": good["role_arn"], "region": "eu-west-1", "external_id": external })
    );

    for (answer, status, says) in [
        (
            Ok(Outcome::Failed("auth".into())),
            StatusCode::UNPROCESSABLE_ENTITY,
            "shows in the project's Secrets",
        ),
        (
            Ok(Outcome::Failed("transient".into())),
            StatusCode::UNPROCESSABLE_ENTITY,
            "check the region",
        ),
        (
            Ok(Outcome::Failed("unsupported".into())),
            StatusCode::UNPROCESSABLE_ENTITY,
            "update it",
        ),
        (
            Err(CheckError::Unavailable),
            StatusCode::SERVICE_UNAVAILABLE,
            "did not answer",
        ),
    ] {
        *gateway.next.lock().unwrap() = Some(answer);
        let r = me().post(&test, good.clone()).await.expect(status);
        assert!(r.body.to_string().contains(says), "{}", r.body);
    }
}
