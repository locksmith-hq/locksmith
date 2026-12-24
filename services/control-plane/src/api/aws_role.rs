//! Signing in to AWS with a role in the customer's account (plan easier-integrations.md, slice S5b).
//!
//! `GET /v1/integrations/aws-role`: what the customer's role must trust (this install's gateway identity, from
//! [`crate::config::ENV_AWS_TRUST_PRINCIPAL`]), the external id it must require (the workspace's public id, the same
//! value the gateway sends when it assumes the role), the CloudFormation template that makes such a role, and a link to
//! the AWS console's quick-create page when the install publishes the template
//! ([`crate::config::ENV_AWS_TEMPLATE_URL`]). Nothing here is secret.
//!
//! `GET .../secrets/{secret_id}/aws-role`: the same for a cloud role, whose credentials agents get. Its external id is
//! the cloud role's own public id, so two projects of a workspace cannot use each other's roles.
//!
//! `POST .../secrets/{secret_id}/aws-role/test`: the gateway assumes the role once, the way an agent's call would, so a
//! wrong trust policy shows before the binding is saved. It is a check like a connection's (`integration_checks`): the
//! gateway reads back what to try, with the external id written here, and its session may do nothing.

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
use crate::integration_check::Outcome;
use crate::problem::{ApiError, Kind};

/// The CloudFormation template a customer deploys (the same file the install publishes at its template URL).
pub const TEMPLATE: &str = include_str!("aws-role-template.yaml");
/// The template of a role agents get credentials of.
pub const AGENT_TEMPLATE: &str = include_str!("aws-agent-role-template.yaml");

/// This install's AWS trust settings.
#[derive(Debug, Clone, Default)]
pub struct AwsTrustSetup {
    pub principal: Option<String>,
    pub template_url: Option<String>,
}

/// How to make the role a connection signs in with.
#[derive(Debug, Serialize, ToSchema)]
pub struct AwsRoleSetup {
    /// Whether this install's gateway can assume a role: without a principal the role sign-in is not offered.
    pub available: bool,
    /// The AWS identity the role trusts (an IAM role or user ARN, or an account id).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    /// The external id the role requires: this workspace's public id, or a cloud role's own.
    pub external_id: String,
    /// The CloudFormation template (YAML) that makes the role.
    pub template: String,
    /// The template's published URL, for the AWS console's quick-create page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_url: Option<String>,
}

/// An IAM role or user ARN (`arn:<partition>:iam::<12 digits>:role/...`), or a bare 12-digit account id.
pub fn valid_principal(p: &str) -> bool {
    let account = |a: &str| a.len() == 12 && a.bytes().all(|b| b.is_ascii_digit());
    if account(p) {
        return true;
    }
    let Some(rest) = p.strip_prefix("arn:") else {
        return false;
    };
    let mut parts = rest.splitn(5, ':');
    let (Some(partition), Some("iam"), Some(""), Some(acct), Some(resource)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    let name = resource
        .strip_prefix("role/")
        .or_else(|| resource.strip_prefix("user/"));
    matches!(partition, "aws" | "aws-cn" | "aws-us-gov")
        && account(acct)
        && name.is_some_and(|n| {
            !n.is_empty()
                && n.len() <= 512
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-/".contains(&b))
        })
}

#[utoipa::path(
    get,
    path = "/v1/integrations/aws-role",
    operation_id = "get_integration_aws_role",
    tag = "integrations",
    summary = "What a role for an AWS connection must trust, and the template that makes it",
    responses(
        (status = 200, description = "The trust settings", body = AwsRoleSetup),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn aws_role(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<AwsRoleSetup>, ApiError> {
    let org_id = org.org_id;
    // The value the gateway sends as the external id when it assumes the role (its spec's `org_public_id`).
    let external_id: String = state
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
    let trust = state.aws_trust();
    Ok(Json(AwsRoleSetup {
        available: trust.principal.is_some(),
        principal: trust.principal.clone(),
        external_id,
        template: TEMPLATE.to_owned(),
        template_url: trust.template_url.clone(),
    }))
}

#[utoipa::path(
    get,
    path = "/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/aws-role",
    operation_id = "get_secret_aws_role",
    tag = "secrets",
    summary = "What the AWS role behind a cloud role must trust, and the template that makes it",
    params(("project_id" = Uuid, Path, description = "Project id"), ("environment_id" = Uuid, Path, description = "Environment id"), ("secret_id" = Uuid, Path, description = "Secret id")),
    responses(
        (status = 200, description = "The trust settings", body = AwsRoleSetup),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn secret_aws_role(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(at): ApiPath<(Uuid, Uuid, Uuid)>,
) -> Result<Json<AwsRoleSetup>, ApiError> {
    // Whoever may see the secret may see what it trusts.
    let Json(secret) = super::secrets::get_one(State(state.clone()), org, ApiPath(at)).await?;
    if !secret.cloud_role {
        return Err(ApiError::not_found());
    }
    let external_id = external_id(&state, org, secret.id).await?;
    let principal = state.aws_trust().principal.clone();
    Ok(Json(AwsRoleSetup {
        available: principal.is_some(),
        principal,
        external_id,
        template: AGENT_TEMPLATE.to_owned(),
        template_url: None,
    }))
}

/// What a cloud role's AWS role must require: the cloud role's own public id.
async fn external_id(state: &AppState, org: OrgBinding, secret: Uuid) -> Result<String, ApiError> {
    Ok(state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                sql::query_scalar("SELECT public_id FROM secrets WHERE id = $1")
                    .bind(secret)
                    .fetch_one(&mut *c)
                    .await
            })
        })
        .await?)
}

/// The role to try.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AwsRoleTest {
    /// `arn:aws:iam::<account>:role/<name>`.
    pub role_arn: String,
    pub region: String,
}

/// The gateway assumed the role.
#[derive(Debug, Serialize, ToSchema)]
pub struct AwsRoleTested {
    /// The AWS account it reached.
    pub account_id: String,
}

/// What a person reads when the role could not be assumed: what to look at, never AWS's own text.
fn refused(reason: &str) -> &'static str {
    match reason {
        "auth" => {
            "AWS refused the role: check its ARN, and that it trusts the principal and requires the external ID that this cloud role shows in the project's Secrets. A role made a moment ago can take a minute to work"
        }
        "invalid" => {
            "this role is in the gateway's own AWS account: use a role in the account agents work in"
        }
        "transient" => "AWS did not answer: check the region, then try again",
        "expired" => "the test took too long to start: try again",
        "not_configured" => {
            "this gateway has no AWS identity to sign in with: an administrator gives it one"
        }
        "unsupported" => "this gateway is older than the API and cannot test a role: update it",
        _ => "the gateway could not assume the role",
    }
}

#[utoipa::path(
    post,
    path = "/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/aws-role/test",
    operation_id = "test_secret_aws_role",
    tag = "secrets",
    summary = "Test the AWS role behind a cloud role: the gateway assumes it once and saves nothing",
    params(("project_id" = Uuid, Path, description = "Project id"), ("environment_id" = Uuid, Path, description = "Environment id"), ("secret_id" = Uuid, Path, description = "Secret id")),
    request_body = AwsRoleTest,
    responses(
        (status = 200, description = "The gateway assumed the role", body = AwsRoleTested),
        WriteErrors,
        (status = 422, description = "The role could not be assumed; the message says what to check", body = crate::problem::Problem, content_type = "application/problem+json"),
        (status = 503, description = "No gateway answered", body = crate::problem::Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn test_secret_aws_role(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(at): ApiPath<(Uuid, Uuid, Uuid)>,
    ApiJson(input): ApiJson<AwsRoleTest>,
) -> Result<Json<AwsRoleTested>, ApiError> {
    // Those who may bind the cloud role to an AWS role.
    org.require(Permission::BindingsManage)?;
    let Json(secret) = super::secrets::get_one(State(state.clone()), org, ApiPath(at)).await?;
    if !secret.cloud_role {
        return Err(ApiError::not_found());
    }
    // Also the partitions the gateway knows, so one it does not is not taken for another refusal.
    if !spec::role_arn(&input.role_arn) || !valid_principal(&input.role_arn) {
        return Err(ApiError::validation("`role_arn` must be an IAM role ARN"));
    }
    if !spec::region(&input.region) {
        return Err(ApiError::validation("`region` must be an AWS region"));
    }
    let account_id = input.role_arn.split(':').nth(4).unwrap_or("").to_owned();
    let config = serde_json::json!({
        "role_arn": input.role_arn,
        "region": input.region,
        "external_id": external_id(&state, org, secret.id).await?,
    });
    let provider = ls_providers::AGENT_AWS_ROLE;
    run_check(&state, org, at.0, provider, config, refused).await?;
    Ok(Json(AwsRoleTested { account_id }))
}

/// Has the gateway sign in once with a cloud role. `provider` says to which cloud, `config` how, and `refused` what a
/// person reads for the gateway's reason when it could not.
pub(super) async fn run_check(
    state: &AppState,
    org: OrgBinding,
    project: Uuid,
    provider: &'static str,
    config: serde_json::Value,
    refused: fn(&str) -> &'static str,
) -> Result<(), ApiError> {
    let unanswered = |message| ApiError::new(Kind::Unavailable, message);
    let checker = state.integration_check().cloned().ok_or_else(|| {
        unanswered("testing a role needs the gateway, and none is set up (LOCKSMITH_GATEWAY_URL)")
    })?;
    let (org_id, by) = (org.org_id, org.user);
    let check_id: Uuid = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                sql::query_scalar(
                    "INSERT INTO integration_checks (org_id, project_id, provider, auth_method, config, created_by) \
                     VALUES ($1, $2, $3, 'role', $4::jsonb, $5) RETURNING id",
                )
                .bind(org_id)
                .bind(project)
                .bind(provider)
                .bind(config.to_string())
                .bind(by)
                .fetch_one(&mut *c)
                .await
            })
        })
        .await?;
    let (outcome, result) = match checker.run(org_id, check_id).await {
        Ok(Outcome::Passed | Outcome::Listed(_)) => ("ok".to_owned(), Ok(())),
        Ok(Outcome::Failed(reason)) => {
            let message = refused(&reason);
            (reason, Err(ApiError::unprocessable(message)))
        }
        Err(e) => {
            tracing::warn!(error.type = e.reason(), "cloud role not tested");
            (
                "gateway_unavailable".to_owned(),
                Err(unanswered(
                    "the gateway did not answer, so the role could not be tested: try again",
                )),
            )
        }
    };
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                sql::query("UPDATE integration_checks SET outcome = $2 WHERE id = $1")
                    .bind(check_id)
                    .bind(outcome)
                    .execute(&mut *c)
                    .await
            })
        })
        .await?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principals() {
        assert!(valid_principal("123456789012"));
        assert!(valid_principal(
            "arn:aws:iam::123456789012:role/locksmith-gateway"
        ));
        assert!(valid_principal("arn:aws-cn:iam::123456789012:user/path/gw"));
        assert!(!valid_principal(
            "arn:aws:sts::123456789012:assumed-role/x/y"
        ));
        assert!(!valid_principal("arn:aws:iam::123456789012:root"));
        assert!(!valid_principal("12345678901"));
        assert!(!valid_principal("*"));
    }

    #[test]
    fn the_agent_template_requires_the_external_id() {
        assert!(AGENT_TEMPLATE.contains("sts:ExternalId: !Ref ExternalId"));
        assert!(AGENT_TEMPLATE.contains("MaxSessionDuration: 3600"));
    }

    #[test]
    fn the_template_requires_the_external_id_and_scopes_access() {
        assert!(TEMPLATE.contains("sts:ExternalId: !Ref ExternalId"));
        assert!(TEMPLATE.contains("secret:${Scope}*"));
        // Parameter Store: the path the provider sends (no trailing slash) and what is under it, nothing beside it.
        assert!(TEMPLATE.contains(":parameter${Scope}\"\n"));
        assert!(TEMPLATE.contains(":parameter${Scope}/*\""));
        assert!(!TEMPLATE.contains("parameter${Scope}*"));
    }
}
