//! `POST /v1/setup`: the first owner of a self-hosted install ([`crate::install`], decision SH-4).
//!
//! While nobody has signed in, the API prints a one-time setup link in its logs. Whoever opens it and signs in
//! sends its token here: they become a user and the owner of the install's workspace, which is created now, and the
//! token is spent. Every failure is the same `404`: no such route on a shared install, a token that is malformed,
//! wrong or already spent, or an install that already has its workspace.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, header};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::ApiJson;
use super::responses::WriteErrors;
use crate::app::AppState;
use crate::audit;
use crate::db::sql;
use crate::invite_token::PresentedInvite;
use crate::problem::ApiError;
use crate::public_id::Kind;
use crate::users::Admission;

/// The token from the setup link. It travels in the body, never a query string. No `Debug`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetupClaim {
    #[schema(value_type = String, format = Password, write_only)]
    pub token: PresentedInvite,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SetupDone {
    /// The workspace's public id: the caller owns it.
    pub org_id: String,
}

/// `POST /v1/setup`: claim a self-hosted install with its one-time setup link.
#[utoipa::path(
    post,
    path = "/v1/setup",
    operation_id = "claim_setup",
    tag = "orgs",
    summary = "Become the owner of a new self-hosted install",
    request_body = SetupClaim,
    responses(
        (status = 200, description = "The caller owns the install's workspace", body = SetupDone),
        WriteErrors,
    ),
)]
pub async fn claim(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(input): ApiJson<SetupClaim>,
) -> Result<Json<SetupDone>, ApiError> {
    let single = state
        .single_workspace()
        .cloned()
        .ok_or_else(ApiError::not_found)?;
    let authorization = headers
        .get(header::AUTHORIZATION)
        .ok_or_else(ApiError::unauthenticated)?;
    let identity = crate::auth::human_identity(&state, authorization.as_bytes()).await?;
    let spent = single
        .take_setup(&input.token)
        .ok_or_else(ApiError::not_found)?;
    let result = set_up(&state, &identity, single.workspace_name.clone()).await;
    if result.is_err() {
        single.restore(spent);
    }
    result.map(Json)
}

async fn set_up(
    state: &AppState,
    identity: &crate::auth::human::HumanIdentity,
    name: String,
) -> Result<SetupDone, ApiError> {
    let existing = state
        .db()
        .without_org(|c| {
            Box::pin(async move { Ok::<_, ApiError>(crate::install::workspace_in(c).await?) })
        })
        .await?;
    if existing.is_some() {
        return Err(ApiError::not_found());
    }
    let user = crate::sign_in_policy::resolve(state, identity, Admission::Setup).await?;
    let id = Uuid::now_v7();
    let owner = user.user_id;
    let org_id = state
        .db()
        .with_org(id, move |c| {
            Box::pin(async move {
                sql::query(
                    "INSERT INTO orgs (id, name, is_install_workspace) VALUES ($1, $2, true)",
                )
                .bind(id)
                .bind(name)
                .execute(&mut *c)
                .await?;
                sql::query(
                    "INSERT INTO memberships (org_id, user_id, role) VALUES ($1, $2, 'owner')",
                )
                .bind(id)
                .bind(owner)
                .execute(&mut *c)
                .await?;
                audit::append(c, id, &audit::org_created(owner, id)).await?;
                Kind::Org.of(c, id).await?.ok_or_else(ApiError::not_found)
            })
        })
        .await?;
    tracing::info!("the install has its owner; sign-up is invite-only from now on");
    Ok(SetupDone { org_id })
}
