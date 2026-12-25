//! `GET /v1/entitlements`: what the bound workspace's plan allows, and how much of each counted
//! limit is used (roadmap T12). Any member may read it; the console shows it.

use axum::Json;
use axum::extract::State;
use serde::Serialize;
use utoipa::ToSchema;

use super::responses::ReadErrors;
use crate::app::AppState;
use crate::auth::OrgBinding;
use crate::plans::{self, Counted, Entitlements};
use crate::problem::ApiError;

/// How many the workspace has now, for the limits the API counts.
#[derive(Debug, Serialize, ToSchema)]
pub struct Usage {
    /// Members, and invites still open.
    pub users: i64,
    pub projects: i64,
    pub agents: i64,
    pub workload_identities: i64,
    pub service_accounts: i64,
    /// KMS keys, except those whose deletion date has passed.
    pub kms_keys: i64,
    /// Successful KMS operations this calendar month (UTC).
    pub kms_operations_this_month: i64,
    /// Repositories scanned for secrets.
    pub scan_repositories: i64,
}

/// The bound workspace's plan, what it includes, and what the workspace uses.
#[derive(Debug, Serialize, ToSchema)]
pub struct EntitlementsResponse {
    #[serde(flatten)]
    pub entitlements: Entitlements,
    pub usage: Usage,
}

#[utoipa::path(
    get,
    path = "/v1/entitlements",
    operation_id = "get_entitlements",
    tag = "plans",
    summary = "The bound workspace's plan, its features, limits and usage",
    responses(
        (status = 200, description = "OK", body = EntitlementsResponse),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<EntitlementsResponse>, ApiError> {
    let body = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let entitlements = plans::read(c, org.org_id).await?;
                let usage = Usage {
                    users: plans::used(c, Counted::Users).await?,
                    projects: plans::used(c, Counted::Projects).await?,
                    agents: plans::used(c, Counted::Agents).await?,
                    workload_identities: plans::used(c, Counted::WorkloadIdentities).await?,
                    service_accounts: plans::used(c, Counted::ServiceAccounts).await?,
                    kms_keys: plans::used(c, Counted::KmsKeys).await?,
                    kms_operations_this_month: plans::kms_operations_this_month(c).await?,
                    scan_repositories: plans::used(c, Counted::ScanRepositories).await?,
                };
                Ok::<_, ApiError>(EntitlementsResponse {
                    entitlements,
                    usage,
                })
            })
        })
        .await?;
    Ok(Json(body))
}
