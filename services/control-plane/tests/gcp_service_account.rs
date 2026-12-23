//! The keyless sign-in of Google Cloud connections (slice S7): the console reads what the customer's service account is
//! named and whom it trusts. The name's suffix is the one the gateway derives from the same workspace.

mod common;

use axum::http::StatusCode;
use common::people::World;
use serde_json::json;

const PRINCIPAL: &str = "gateway@locksmith-test.iam.gserviceaccount.com";

#[tokio::test]
async fn a_member_reads_the_principal_and_their_workspace_s_account_name() {
    let w = World::start_with(|s| s.with_gcp_trust_principal(Some(PRINCIPAL.to_owned()))).await;
    let mut names = Vec::new();
    for name in ["gcp-one", "gcp-two"] {
        let created = w
            .anonymous()
            .post("/v1/orgs", json!({ "name": name }))
            .await
            .expect(StatusCode::CREATED);
        let public = created.body["id"].as_str().unwrap().to_owned();
        let r = w
            .anonymous()
            .dev(w.internal_id(&public).await)
            .get("/v1/integrations/gcp-service-account")
            .await
            .expect(StatusCode::OK);
        assert_eq!(r.body["available"], true);
        assert_eq!(r.body["principal"], PRINCIPAL);
        let id = r.body["account_id"].as_str().unwrap().to_owned();
        assert_eq!(
            id,
            format!("locksmith-{}", ls_providers::gcp::account_suffix(&public))
        );
        assert!(id.len() <= 30, "Google's limit for an account id");
        names.push(id);
    }
    assert_ne!(names[0], names[1]);
}

#[tokio::test]
async fn without_a_gateway_identity_it_is_not_available() {
    let w = World::start().await;
    let created = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": "gcp-none" }))
        .await
        .expect(StatusCode::CREATED);
    let org = w.internal_id(created.body["id"].as_str().unwrap()).await;
    let r = w
        .anonymous()
        .dev(org)
        .get("/v1/integrations/gcp-service-account")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["available"], false);
    assert!(r.body.get("principal").is_none());
}
