//! The install's own GitHub App (plan easier-integrations.md, slice S4c).
//!
//! - `GET /v1/integrations/github-app`: whether the install has a GitHub App and whether one can be made here (a
//!   self-hosted install whose gateway can save it). Owners and admins.
//! - `POST /v1/integrations/github-app/setups`: an owner or admin starts making it with GitHub's manifest flow. The
//!   answer holds the popup's address on the gateway and a binding for the popup only; the gateway then posts the
//!   manifest to GitHub, takes GitHub's answer and keeps the app's key and secrets. None of them reaches this API.
//!
//! The gateway holds the app ([`crate::oauth_apps::OAuthApps::github_app`]); this API only relays.

use axum::Json;
use axum::extract::State;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use super::extract::ApiJson;
use super::responses::{CreateErrors, ReadErrors};
use crate::app::AppState;
use crate::audit;
use crate::auth::OrgBinding;
use crate::authz::Permission;
use crate::oauth_apps::{GithubAppStatus, SetupError};
use crate::problem::{ApiError, Kind};

#[utoipa::path(
    get,
    path = "/v1/integrations/github-app",
    operation_id = "get_integration_github_app",
    tag = "integrations",
    summary = "The install's GitHub App, and whether one can be made here",
    responses(
        (status = 200, description = "The app, if any", body = GithubAppStatus),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn github_app(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<GithubAppStatus>, ApiError> {
    org.require(Permission::GithubAppManage)?;
    let Some(apps) = state.oauth_apps() else {
        return Ok(Json(GithubAppStatus {
            app: None,
            can_create: false,
        }));
    };
    let status = apps.github_app().await.map_err(|e| {
        tracing::warn!(reason = e.reason(), "gateway github app status unavailable");
        ApiError::new(
            Kind::Unavailable,
            "the gateway did not say which GitHub App it has",
        )
    })?;
    Ok(Json(status))
}

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewGithubAppSetup {
    /// The GitHub organization to make the app in (its login). Without it the app is made in the account of whoever
    /// creates it, and only that account can install it.
    #[serde(default)]
    pub organization: Option<String>,
}

/// A setup started: open `start_url` in a popup and hand it `binding`.
#[derive(Debug, Serialize, ToSchema)]
pub struct GithubAppSetupStarted {
    /// The gateway's `/oauth/github-app/new` for this setup, valid for an hour, once.
    pub start_url: String,
    /// Hand it to the popup only: when its page posts `{type: "locksmith-github-app-ready"}`, answer
    /// `{type: "locksmith-github-app-binding", binding}` with `postMessage` to the gateway's origin. Never put it in a
    /// URL.
    pub binding: String,
}

#[utoipa::path(
    post,
    path = "/v1/integrations/github-app/setups",
    operation_id = "start_integration_github_app_setup",
    tag = "integrations",
    summary = "Start making the install's own GitHub App",
    request_body = NewGithubAppSetup,
    responses(
        (status = 201, description = "Open the popup", body = GithubAppSetupStarted),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn start_setup(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(body): ApiJson<NewGithubAppSetup>,
) -> Result<(axum::http::StatusCode, Json<GithubAppSetupStarted>), ApiError> {
    org.require(Permission::GithubAppManage)?;
    let organization = body
        .organization
        .map(|o| o.trim().to_owned())
        .filter(|o| !o.is_empty());
    if organization.as_deref().is_some_and(|o| !is_login(o)) {
        return Err(ApiError::new(
            Kind::Validation,
            "organization must be a GitHub organization's login",
        ));
    }
    let Some(apps) = state.oauth_apps() else {
        return Err(not_available());
    };
    let binding = {
        let r = ls_crypto::SecretKey32::random()
            .map_err(|_| ApiError::new(Kind::Internal, "no randomness available"))?;
        B64URL.encode(r.expose())
    };
    let binding_hash = B64URL.encode(Sha256::digest(binding.as_bytes()));
    let flow_state = apps
        .github_app_setup(&binding_hash, organization.as_deref())
        .await
        .map_err(|e| match e {
            SetupError::NotAvailable => not_available(),
            SetupError::BadOrganization => ApiError::new(
                Kind::Validation,
                "organization must be a GitHub organization's login",
            ),
            SetupError::Busy => ApiError::new(
                Kind::TooManyRequests,
                "too many GitHub App setups are waiting; try again within the hour",
            ),
            SetupError::Unavailable => {
                ApiError::new(Kind::Unavailable, "the gateway did not start the setup")
            }
        })?;
    let start_url = apps.github_app_setup_url(&flow_state);
    let org_id = org.org_id;
    let actor = org.actor();
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                audit::append(c, org_id, &audit::github_app_setup_started(actor, org_id)).await
            })
        })
        .await?;
    tracing::info!(org.id = %org_id, "github app setup started");
    Ok((
        axum::http::StatusCode::CREATED,
        Json(GithubAppSetupStarted { start_url, binding }),
    ))
}

fn not_available() -> ApiError {
    ApiError::new(
        Kind::Conflict,
        "this install already has a GitHub App, or its gateway cannot save one",
    )
}

/// A GitHub account login: letters, digits and single hyphens, at most 39.
fn is_login(s: &str) -> bool {
    (1..=39).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("--")
}

#[cfg(test)]
mod tests {
    use super::is_login;

    #[test]
    fn logins_are_github_logins() {
        for ok in ["acme", "acme-co", "a1"] {
            assert!(is_login(ok), "{ok}");
        }
        for bad in ["", "-a", "a-", "a--b", "a b", "a/b", &"x".repeat(40)] {
            assert!(!is_login(bad), "{bad}");
        }
    }
}
