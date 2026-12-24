//! Google Cloud access for agents with no stored key (roadmap `keyless-cloud-access.md`, slice K3).
//!
//! `GET .../secrets/{secret_id}/gcp-access`: what a workload identity provider in the customer's project must trust: the
//! workspace's issuer at the gateway, which signs the identity tokens, and the subject they name, the cloud role's own
//! public id. Nothing here is secret.
//!
//! `POST .../secrets/{secret_id}/gcp-access/test`: the gateway signs in once, the way an agent's call would, and drops
//! the token, so a provider that trusts something else shows before the binding is saved.

use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath};
use super::responses::{ReadErrors, WriteErrors};
use crate::app::AppState;
use crate::auth::OrgBinding;
use crate::authz::Permission;
use crate::db::sql;
use crate::gateway_binding_spec as spec;
use crate::problem::ApiError;

/// Where the gateway serves a workspace's issuer (`workload_issuer.rs` there).
const ISSUER_PATH: &str = "/v1/workload/";

/// What a Google Cloud project must trust.
#[derive(Debug, Serialize, ToSchema)]
pub struct GcpAccessSetup {
    /// Whether Google can reach this install's gateway to check its tokens: it reads `https` addresses only.
    pub available: bool,
    /// The provider's issuer URI: this workspace's address at the gateway.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// The subject of the tokens: this cloud role's own id. Give access to it alone, not to the whole pool.
    pub subject: String,
}

/// The cloud role's and the workspace's public ids; `404` for a secret that is no cloud role.
async fn ids(
    state: &AppState,
    org: OrgBinding,
    at: (Uuid, Uuid, Uuid),
) -> Result<(String, String), ApiError> {
    // Whoever may see the secret may see what stands for it.
    let Json(secret) = super::secrets::get_one(State(state.clone()), org, ApiPath(at)).await?;
    if !secret.cloud_role {
        return Err(ApiError::not_found());
    }
    let workspace = org.org_id;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let subject = sql::query_scalar("SELECT public_id FROM secrets WHERE id = $1")
                    .bind(secret.id)
                    .fetch_one(&mut *c)
                    .await?;
                let workspace = sql::query_scalar("SELECT public_id FROM orgs WHERE id = $1")
                    .bind(workspace)
                    .fetch_one(&mut *c)
                    .await?;
                Ok::<_, ApiError>((subject, workspace))
            })
        })
        .await
}

#[utoipa::path(
    get,
    path = "/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/gcp-access",
    operation_id = "get_secret_gcp_access",
    tag = "secrets",
    summary = "What a Google Cloud project must trust to let agents in with a cloud role",
    params(("project_id" = Uuid, Path, description = "Project id"), ("environment_id" = Uuid, Path, description = "Environment id"), ("secret_id" = Uuid, Path, description = "Secret id")),
    responses(
        (status = 200, description = "The trust settings", body = GcpAccessSetup),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn secret_gcp_access(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(at): ApiPath<(Uuid, Uuid, Uuid)>,
) -> Result<Json<GcpAccessSetup>, ApiError> {
    let (subject, workspace) = ids(&state, org, at).await?;
    let issuer = state
        .agent_oauth()
        .and_then(|oauth| oauth.gateway_url.as_deref())
        .filter(|base| base.starts_with("https://"))
        // As the gateway writes it in its tokens: Google compares the text.
        .and_then(|base| url::Url::parse(base).ok())
        .map(|base| {
            let base = base.as_str().trim_end_matches('/');
            format!("{base}{ISSUER_PATH}{workspace}")
        });
    Ok(Json(GcpAccessSetup {
        available: issuer.is_some(),
        issuer,
        subject,
    }))
}

/// The access to try.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GcpAccessTest {
    /// `projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`.
    pub provider: String,
    /// The service account agents act as; none when the subject has access itself.
    #[serde(default)]
    pub service_account: Option<String>,
}

/// The gateway signed in.
#[derive(Debug, Serialize, ToSchema)]
pub struct GcpAccessTested {
    /// The number of the Google Cloud project whose provider let it in.
    pub project_number: String,
}

/// What a person reads when the sign-in failed: what to look at, never Google's own text.
fn refused(reason: &str) -> &'static str {
    match reason {
        "transient" | "rate_limited" => "Google Cloud did not answer: try again",
        "expired" => "the test took too long to start: try again",
        "not_configured" => {
            "this gateway signs no identity tokens: an administrator gives it an issuer key (LOCKSMITH_GATEWAY_ISSUER_KEY)"
        }
        "unsupported" => {
            "this gateway is older than the API and cannot test Google Cloud access: update it"
        }
        "account" => {
            "Google Cloud let the gateway in, but not as the service account: give the subject that this cloud role shows in the project's Secrets the Workload Identity User role on it, and turn on the IAM Service Account Credentials API. A change made a moment ago can take a few minutes to work"
        }
        _ => {
            "Google Cloud refused the gateway: check the provider's name, that it trusts the issuer this cloud role shows in the project's Secrets, and that it maps google.subject to assertion.sub. A provider made a moment ago can take a few minutes to work"
        }
    }
}

#[utoipa::path(
    post,
    path = "/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/gcp-access/test",
    operation_id = "test_secret_gcp_access",
    tag = "secrets",
    summary = "Test the Google Cloud access behind a cloud role: the gateway signs in once and saves nothing",
    params(("project_id" = Uuid, Path, description = "Project id"), ("environment_id" = Uuid, Path, description = "Environment id"), ("secret_id" = Uuid, Path, description = "Secret id")),
    request_body = GcpAccessTest,
    responses(
        (status = 200, description = "The gateway signed in", body = GcpAccessTested),
        WriteErrors,
        (status = 422, description = "The gateway was not let in; the message says what to check", body = crate::problem::Problem, content_type = "application/problem+json"),
        (status = 503, description = "No gateway answered", body = crate::problem::Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn test_secret_gcp_access(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(at): ApiPath<(Uuid, Uuid, Uuid)>,
    ApiJson(input): ApiJson<GcpAccessTest>,
) -> Result<Json<GcpAccessTested>, ApiError> {
    // Those who may bind the cloud role to a provider.
    org.require(Permission::BindingsManage)?;
    let (subject, _) = ids(&state, org, at).await?;
    spec::gcp_fields("", &input.provider, input.service_account.as_deref())?;
    let project_number = input.provider.split('/').nth(1).unwrap_or("").to_owned();
    // The gateway takes the workspace from the check itself.
    let mut config = serde_json::json!({ "provider": input.provider, "subject": subject });
    if let Some(account) = input.service_account {
        config["service_account"] = account.into();
    }
    super::aws_role::run_check(
        &state,
        org,
        at.0,
        ls_providers::AGENT_GCP_ACCESS,
        config,
        refused,
    )
    .await?;
    Ok(Json(GcpAccessTested { project_number }))
}
