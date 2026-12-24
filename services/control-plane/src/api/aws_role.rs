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

use axum::Json;
use axum::extract::State;
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::ApiPath;
use super::responses::ReadErrors;
use crate::app::AppState;
use crate::auth::OrgBinding;
use crate::db::sql;
use crate::problem::ApiError;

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
    let external_id: String = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                sql::query_scalar("SELECT public_id FROM secrets WHERE id = $1")
                    .bind(secret.id)
                    .fetch_one(&mut *c)
                    .await
            })
        })
        .await?;
    let principal = state.aws_trust().principal.clone();
    Ok(Json(AwsRoleSetup {
        available: principal.is_some(),
        principal,
        external_id,
        template: AGENT_TEMPLATE.to_owned(),
        template_url: None,
    }))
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
