//! Workspace holds from the API ([`crate::holds`]).
//!
//! Any member reads the workspace's live holds, so the console can say what is stopped and why.
//! Owners and admins place and lift the `admin.*` holds; every other key belongs to the service
//! that placed it (billing, security) and is refused here. Services read the holds with the
//! service token.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::extract::{ApiJson, ApiPath};
use super::responses::{InternalReadErrors, ReadErrors, WriteErrors};
use crate::app::AppState;
use crate::auth::{OrgBinding, ServiceOrgBinding};
use crate::authz::Permission;
use crate::holds::{self, Hold};
use crate::problem::ApiError;

/// The workspace's live holds, oldest first. Empty when nothing is stopped.
#[derive(Debug, Serialize, ToSchema)]
pub struct WorkspaceHolds {
    pub items: Vec<Hold>,
}

/// An admin hold to place: what it stops and why.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewHold {
    /// `changes`, `agents`, `relay`, or a name a feature checks.
    pub stops: Vec<String>,
    /// Shown to the workspace's people while the hold stands (1 to 500 characters).
    pub reason: String,
}

async fn read(
    state: &AppState,
    org: impl Into<crate::db::Scope>,
    org_id: uuid::Uuid,
) -> Result<WorkspaceHolds, ApiError> {
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { Ok::<_, ApiError>(holds::active(c, org_id).await?.0) })
        })
        .await?;
    Ok(WorkspaceHolds { items })
}

#[utoipa::path(
    get,
    path = "/v1/orgs/current/holds",
    operation_id = "list_workspace_holds",
    tag = "orgs",
    summary = "List the workspace's live holds",
    description = "What is stopped in the workspace right now and why: an admin's agent pause, a billing suspension, a security quarantine. Any member may read it.",
    responses(
        (status = 200, description = "OK", body = WorkspaceHolds),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<WorkspaceHolds>, ApiError> {
    Ok(Json(read(&state, org, org.org_id).await?))
}

fn admin_key(key: &str) -> Result<(), ApiError> {
    match key.split_once('.') {
        Some(("admin", _)) if holds::valid_key(key) => Ok(()),
        Some(_) if holds::valid_key(key) => Err(ApiError::forbidden()),
        _ => Err(ApiError::not_found()),
    }
}

#[utoipa::path(
    put,
    path = "/v1/orgs/current/holds/{key}",
    operation_id = "place_workspace_hold",
    tag = "orgs",
    summary = "Place or change an admin hold on the workspace",
    description = "Owners and admins only, and only `admin.*` keys: other holds belong to the service that placed them. Placing the same hold again records nothing.",
    params(("key" = String, Path, description = "The hold's key, such as `admin.agents`")),
    request_body = NewHold,
    responses(
        (status = 200, description = "The workspace's live holds", body = WorkspaceHolds),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn place(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key): ApiPath<String>,
    ApiJson(input): ApiJson<NewHold>,
) -> Result<Json<WorkspaceHolds>, ApiError> {
    org.require(Permission::HoldsManage)?;
    admin_key(&key)?;
    let org_id = org.org_id;
    let actor = org.actor();
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let stops: Vec<&str> = input.stops.iter().map(String::as_str).collect();
                holds::place(c, org_id, &key, &stops, &input.reason, actor).await
            })
        })
        .await?;
    state.forget_holds(org_id);
    Ok(Json(read(&state, org, org_id).await?))
}

#[utoipa::path(
    delete,
    path = "/v1/orgs/current/holds/{key}",
    operation_id = "lift_workspace_hold",
    tag = "orgs",
    summary = "Lift an admin hold",
    description = "Owners and admins only, and only `admin.*` keys. `404` when no such hold stands.",
    params(("key" = String, Path, description = "The hold's key, such as `admin.agents`")),
    responses(
        (status = 204, description = "Lifted"),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn lift(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key): ApiPath<String>,
) -> Result<StatusCode, ApiError> {
    org.require(Permission::HoldsManage)?;
    admin_key(&key)?;
    let org_id = org.org_id;
    let actor = org.actor();
    let lifted = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { holds::lift(c, org_id, &key, actor).await })
        })
        .await?;
    state.forget_holds(org_id);
    if lifted {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found())
    }
}

#[utoipa::path(
    get,
    path = "/internal/v1/holds",
    operation_id = "get_internal_workspace_holds",
    tag = "internal",
    summary = "Read the workspace's live holds (services only)",
    description = "For a service that checks a stop name of its own, such as a feature that a hold stops by name. Never cache it longer than a few seconds.",
    params(
        ("X-Locksmith-Org" = uuid::Uuid, Header, description = "The org the service acts for"),
    ),
    responses(
        (status = 200, description = "OK", body = WorkspaceHolds),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn internal(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
) -> Result<Json<WorkspaceHolds>, ApiError> {
    Ok(Json(read(&state, org.org_id, org.org_id).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_admin_keys_are_placed_from_the_api() {
        assert!(admin_key("admin.agents").is_ok());
        assert!(admin_key("admin.changes").is_ok());
        assert_eq!(
            admin_key("billing.suspension").unwrap_err().kind,
            crate::problem::Kind::Forbidden
        );
        assert_eq!(
            admin_key("nonsense").unwrap_err().kind,
            crate::problem::Kind::NotFound
        );
    }
}
