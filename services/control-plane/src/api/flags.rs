//! `GET /v1/flags`: the release toggles, evaluated, so the console can hide unfinished pages.
//!
//! Flags are not workspace data: every workspace sees the same set, and the open build has none (every
//! flag answers with the default written in the code, so the list is empty). A hosted build injects its
//! store with [`crate::app::AppState::with_flags`]. Any signed-in member may read the list.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use serde::Serialize;
use utoipa::ToSchema;

use super::responses::ReadErrors;
use crate::app::AppState;
use crate::auth::OrgBinding;
use crate::problem::ApiError;

/// One flag's answer.
#[derive(Debug, Serialize, ToSchema)]
pub struct FlagValue {
    /// The value to use. `null` means "use the default written in your code" (the flag is off, missing,
    /// or could not be evaluated).
    pub result: serde_json::Value,
    /// The variant served, when the flag served one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    /// Why: `STATIC`, `DISABLED`, `DEFAULT`, `STALE` or `ERROR`.
    pub reason: String,
    /// What went wrong, with reason `ERROR`: `PROVIDER_NOT_READY`, `FLAG_NOT_FOUND`, `TYPE_MISMATCH` or
    /// `GENERAL`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Every release toggle, by key.
#[derive(Debug, Serialize, ToSchema)]
pub struct FlagsResponse {
    pub flags: BTreeMap<String, FlagValue>,
}

#[utoipa::path(
    get,
    path = "/v1/flags",
    operation_id = "list_flags",
    tag = "flags",
    summary = "Release toggles, evaluated",
    responses(
        (status = 200, description = "OK", body = FlagsResponse),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    _org: OrgBinding,
) -> Result<Json<FlagsResponse>, ApiError> {
    let flags = state.flags();
    flags.refresh_if_due().await;
    let flags = flags
        .all()
        .into_iter()
        .map(|(key, eval)| {
            let value = FlagValue {
                result: eval.value,
                variant: eval.variant,
                reason: eval.reason.as_str().to_owned(),
                error_code: eval.error.map(|e| e.as_str().to_owned()),
            };
            (key, value)
        })
        .collect();
    Ok(Json(FlagsResponse { flags }))
}
