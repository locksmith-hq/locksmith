//! The user deletes their own account, and undoes it ([`crate::account_deletion`]).
//!
//! * `GET /v1/me/deletion`: what deleting it does to each of their workspaces, or when it is erased once they asked.
//! * `POST /v1/me/deletion`: delete it. From then on every other route refuses them (`403` account-deletion-pending).
//! * `DELETE /v1/me/deletion`: keep it after all. Signing in is all it takes.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use ls_audit::Actor;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;

use super::extract::ApiJson;
use super::responses::{ReadErrors, WriteErrors};
use crate::account_deletion::{self as deletion, Fate};
use crate::app::AppState;
use crate::auth::{HumanSession, LeavingSession};
use crate::notify::told;
use crate::problem::{ApiError, Kind};
use crate::second_step;

/// What deleting the account does to one workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceFate {
    /// The user leaves it; the others keep it.
    Left,
    /// It has no other member, so it is deleted too, and comes back if the account does.
    Deleted,
    /// It has other members and no other owner: the user makes one, or deletes it, first.
    NeedsOwner,
    /// The workspace of this self-hosted install, which cannot be deleted: the user makes someone else an owner first.
    Install,
    /// It has no other member, and cannot be deleted now: `reason` says why.
    Kept,
}

impl From<Fate> for WorkspaceFate {
    fn from(f: Fate) -> Self {
        match f {
            Fate::Left => Self::Left,
            Fate::Deleted => Self::Deleted,
            Fate::NeedsOwner => Self::NeedsOwner,
            Fate::Install => Self::Install,
            Fate::Kept => Self::Kept,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DeletionWorkspace {
    /// Public id of the workspace.
    pub id: String,
    pub name: String,
    pub outcome: WorkspaceFate,
    /// Why it cannot be deleted now, when `outcome` is `kept`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Its members other than the user.
    pub other_members: i64,
    pub secret_count: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AccountDeletion {
    /// When the account is erased, once the user asked for it. Absent for an account that is not being deleted.
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub erase_after: Option<OffsetDateTime>,
    /// The account's email address: what `POST` asks to be typed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// The user's company manages the account, so only its admins can remove it.
    pub managed: bool,
    /// Days the user has to undo it.
    pub undo_days: i32,
    /// The user's workspaces. None once the account is being deleted.
    pub workspaces: Vec<DeletionWorkspace>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteAccount {
    /// The account's email address, or `delete my account` for one that has none.
    pub confirm: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DeletionScheduled {
    /// When the account is erased. Signing in before then can undo it.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub erase_after: OffsetDateTime,
}

/// What a user with no email address types.
const CONFIRM_WITHOUT_EMAIL: &str = "delete my account";

async fn install_workspace(state: &AppState) -> Result<Option<uuid::Uuid>, ApiError> {
    match state.single_workspace() {
        Some(_) => crate::install::workspace(state.db()).await,
        None => Ok(None),
    }
}

#[utoipa::path(
    get,
    path = "/v1/me/deletion",
    operation_id = "get_my_deletion",
    tag = "me",
    summary = "What deleting your account does, or when it is erased",
    description = "Open to a user whose account waits to be deleted, whom every other route refuses (`403` account-deletion-pending).",
    responses((status = 200, description = "OK", body = AccountDeletion), ReadErrors),
    security(("bearer" = [])),
)]
pub async fn get(
    State(state): State<AppState>,
    LeavingSession(s): LeavingSession,
) -> Result<Json<AccountDeletion>, ApiError> {
    let install = install_workspace(&state).await?;
    let managed = state
        .sign_in_policy()
        .manages_account(state.db(), s.user_id)
        .await?;
    let user = s.user_id;
    let (erase_after, workspaces) = state
        .db()
        .with_account(user, move |c| {
            Box::pin(async move {
                let at = deletion::erase_after(c, user).await?;
                let workspaces = match at {
                    Some(_) => Vec::new(),
                    None => deletion::workspaces(c, user, install, false).await?,
                };
                Ok::<_, ApiError>((at, workspaces))
            })
        })
        .await?;
    Ok(Json(AccountDeletion {
        erase_after,
        email: s.email,
        managed,
        undo_days: deletion::UNDO_DAYS,
        workspaces: workspaces
            .into_iter()
            .map(|w| DeletionWorkspace {
                id: w.public_id,
                name: w.name,
                outcome: w.fate.into(),
                reason: w.reason,
                other_members: w.others,
                secret_count: w.secrets,
            })
            .collect(),
    }))
}

#[utoipa::path(
    post,
    path = "/v1/me/deletion",
    operation_id = "delete_my_account",
    tag = "me",
    summary = "Delete your account",
    description = "Access ends at once, on every device; the account is erased 30 days later unless the user signs in and undoes it. They leave each workspace that has other members; one that has none is deleted with the account. `409` while they are the last owner of a workspace with other members, or while a workspace that would go with the account cannot be deleted. `403` for an account a company manages, and for a token that is not the console's. Needs a code entered in the last 10 minutes (`403` step-up-required).",
    request_body = DeleteAccount,
    responses((status = 200, description = "Waiting to be deleted", body = DeletionScheduled), WriteErrors),
    security(("bearer" = [])),
)]
pub async fn schedule(
    State(state): State<AppState>,
    s: HumanSession,
    ApiJson(input): ApiJson<DeleteAccount>,
) -> Result<Json<DeletionScheduled>, ApiError> {
    second_step::from_console(
        &state,
        &s,
        "Delete your account in the console, in your browser.",
    )?;
    if state
        .sign_in_policy()
        .manages_account(state.db(), s.user_id)
        .await?
    {
        return Err(ApiError::new(
            Kind::Forbidden,
            "Your company manages this account. Ask its admin to remove it.",
        ));
    }
    let expected = s.email.as_deref().unwrap_or(CONFIRM_WITHOUT_EMAIL).trim();
    if !input.confirm.trim().eq_ignore_ascii_case(expected) {
        return Err(ApiError::validation("invalid field: confirm"));
    }
    second_step::require_step_up(&state, &s).await?;
    let install = install_workspace(&state).await?;
    let user = s.user_id;
    let (at, reader) = state
        .db()
        .with_account(user, move |c| {
            Box::pin(async move {
                let at = deletion::schedule(c, user, install, Actor::User(user)).await?;
                Ok::<_, ApiError>((at, told::account_reader(c, user).await?))
            })
        })
        .await?;
    tracing::info!(user_id = %user, "account deletion scheduled");
    // Every route refuses them already; ending the sessions also forgets their tokens.
    if let Err(e) = super::devices::end_every_session(&state, user).await {
        tracing::warn!(user_id = %user, error.type = e.error_type(), "sessions of a deleted account not ended");
    }
    if let Some(r) = reader {
        let mail = told::account_deleted_mail(&r, at, state.emailed_console_url());
        told::send(
            &state,
            mail.to(
                &r.email,
                format!("account-deleted-{user}-{}", at.unix_timestamp()),
            ),
        )
        .await;
    }
    Ok(Json(DeletionScheduled { erase_after: at }))
}

#[utoipa::path(
    delete,
    path = "/v1/me/deletion",
    operation_id = "keep_my_account",
    tag = "me",
    summary = "Undo the deletion of your account",
    description = "Brings back the account and the workspaces that were deleted with it. A workspace the user left stays left: someone there invites them again. `409` when the account is not being deleted, or its 30 days have passed.",
    responses((status = 204, description = "Kept"), WriteErrors),
    security(("bearer" = [])),
)]
pub async fn undo(
    State(state): State<AppState>,
    LeavingSession(s): LeavingSession,
) -> Result<StatusCode, ApiError> {
    let user = s.user_id;
    state
        .db()
        .with_account(user, move |c| {
            Box::pin(async move { deletion::undo(c, user, Actor::User(user)).await })
        })
        .await?;
    tracing::info!(user_id = %user, "account deletion undone");
    Ok(StatusCode::NO_CONTENT)
}
