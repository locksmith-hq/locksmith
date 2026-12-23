//! Signing in to Google Cloud with a service account in the customer's project, and no key (plan
//! easier-integrations.md, slice S7).
//!
//! `GET /v1/integrations/gcp-service-account`: the Google identity that must be allowed to create tokens for the
//! customer's service account (this install's gateway identity, from [`crate::config::ENV_GCP_TRUST_PRINCIPAL`]), and
//! what that account's name must end with. Google has no external id, so the name carries the workspace; the gateway
//! derives the same suffix from the run's own workspace and refuses any other account. Nothing here is secret.

use axum::Json;
use axum::extract::State;
use serde::Serialize;
use utoipa::ToSchema;

use super::responses::ReadErrors;
use crate::app::AppState;
use crate::auth::OrgBinding;
use crate::db::sql;
use crate::problem::ApiError;

/// How to make the service account a connection signs in with.
#[derive(Debug, Serialize, ToSchema)]
pub struct GcpServiceAccountSetup {
    /// Whether this install's gateway has a Google identity: without one this sign-in is not offered.
    pub available: bool,
    /// The service account that must hold the Service Account Token Creator role on the customer's account.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "locksmith-gateway@locksmith-prod.iam.gserviceaccount.com")]
    pub principal: Option<String>,
    /// What the name of the customer's account must be: it ends with this workspace's suffix.
    #[schema(example = "locksmith-1a2b3c4d5e")]
    pub account_id: String,
}

/// A service account's address (`name@project.iam.gserviceaccount.com`).
pub fn valid_principal(p: &str) -> bool {
    let plain = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.".contains(&b))
    };
    p.strip_suffix(".gserviceaccount.com")
        .and_then(|p| p.split_once('@'))
        .is_some_and(|(name, project)| plain(name) && plain(project))
}

#[utoipa::path(
    get,
    path = "/v1/integrations/gcp-service-account",
    operation_id = "get_integration_gcp_service_account",
    tag = "integrations",
    summary = "What a service account for a Google Cloud connection must be named, and whom it must trust",
    responses(
        (status = 200, description = "The trust settings", body = GcpServiceAccountSetup),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn gcp_service_account(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<GcpServiceAccountSetup>, ApiError> {
    let org_id = org.org_id;
    // The value the gateway derives the suffix from (its spec's `org_public_id`).
    let public_id: String = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                sql::query_scalar("SELECT public_id FROM orgs WHERE id = $1")
                    .bind(org_id)
                    .fetch_one(&mut *c)
                    .await
            })
        })
        .await?;
    let principal = state.gcp_trust_principal();
    Ok(Json(GcpServiceAccountSetup {
        available: principal.is_some(),
        principal: principal.map(str::to_owned),
        account_id: format!(
            "locksmith-{}",
            ls_providers::gcp::account_suffix(&public_id)
        ),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principals() {
        assert!(valid_principal(
            "gateway@locksmith-prod.iam.gserviceaccount.com"
        ));
        assert!(valid_principal("123-compute@developer.gserviceaccount.com"));
        for bad in [
            "",
            "someone@example.com",
            "@x.iam.gserviceaccount.com",
            "a b@x.iam.gserviceaccount.com",
            "allUsers",
        ] {
            assert!(!valid_principal(bad), "{bad}");
        }
    }
}
