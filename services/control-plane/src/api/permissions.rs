//! `GET /v1/orgs/current/permissions`: what the caller may do across the bound workspace now, for the console to show
//! only that. It gives nothing: every route checks for itself.

use axum::Json;
use axum::extract::State;
use serde::Serialize;
use utoipa::ToSchema;

use super::responses::ReadErrors;
use crate::app::AppState;
use crate::auth::{OrgBinding, OrgRole};
use crate::problem::ApiError;

/// What the caller may do across the workspace.
#[derive(Debug, Serialize, ToSchema)]
pub struct CallerPermissions {
    /// The caller's built-in role; `null` for the development caller.
    #[schema(required)]
    pub role: Option<OrgRole>,
    /// The keys of the permissions the caller holds, such as `audit.view`, by their role and what their token allows.
    /// What they may do in a project, and with what is their own, is not in the list.
    pub permissions: Vec<String>,
}

#[utoipa::path(
    get,
    path = "/v1/orgs/current/permissions",
    operation_id = "get_my_permissions",
    tag = "orgs",
    summary = "What the caller may do in the bound workspace",
    responses(
        (status = 200, description = "OK", body = CallerPermissions),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn mine(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<CallerPermissions>, ApiError> {
    let permissions = state
        .roles()
        .permissions()
        .filter(|p| org.has(*p))
        .map(|p| p.key().to_owned())
        .collect();
    Ok(Json(CallerPermissions {
        role: org.role,
        permissions,
    }))
}
