//! The IAM role sign-in of AWS connections (slice S5b): the console reads what a customer's role trusts. The external
//! id is the workspace's public id, the same value the gateway sends when it assumes the role.

mod common;

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::api::aws_role::AwsTrustSetup;
use serde_json::json;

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
