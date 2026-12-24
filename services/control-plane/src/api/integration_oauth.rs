//! Signing in to another system with OAuth (plan easier-integrations.md, slice S3; migration 0113).
//!
//! - `GET /v1/integrations/oauth-apps`: the providers this install can sign in to with OAuth (an OAuth sign-in in the
//!   provider's manifest, and an app for it at the gateway).
//! - `POST /v1/projects/{project_id}/oauth-flows`: someone who manages the project starts a sign-in
//!   (`POST /v1/integrations/oauth-flows`: an owner or admin, for a connection with no project). The answer holds
//!   the popup's address on the gateway (`/oauth/start?state=...`), valid for [`START_WINDOW_SECS`].
//! - `GET /v1/integrations/oauth-flows/{flow_id}`: how it went, for the person who started it. Once done it names the stored token
//!   set by `credential_ref`, which a connection's sign-in field then names, as it names a token typed in the dialog.
//!
//! The gateway (service token, org header) drives the rest:
//! - `POST /internal/v1/oauth-flows/start`: the popup opened; the flow's provider and PKCE challenge, once.
//! - `POST /internal/v1/oauth-flows/exchange`: the provider sent the browser back; the PKCE verifier, once.
//! - `PUT /internal/v1/oauth-flows/{flow_id}`: the token set, sealed to the seal key of the flow's environment, or
//!   the fixed reason it failed.
//! - `POST /internal/v1/connections/{connection_id}/oauth-refresh`: a run found the access token expired and asks for
//!   the lease to refresh it, so two runs never spend one refresh token.
//! - `PUT /internal/v1/connections/{connection_id}/oauth-credential`: the refreshed token set, which takes the place
//!   of the old one in the connection's sign-in.
//!
//! No token reaches this API in the clear: it stores what the gateway sealed. The state the popup carries is kept only
//! as its hash; nothing here logs a state, a verifier or a token.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath};
use super::integrations::{
    CredentialRef, credential_id, lock_connection, manifest, require_home_manager,
};
use super::responses::{
    CreateErrors, InternalReadErrors, InternalWriteErrors, ListErrors, ReadErrors,
};
use super::{created, mcp_oauth, utc};
use crate::app::AppState;
use crate::auth::{OrgBinding, ServiceOrgBinding};
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, Row};
use crate::live::{self, Topic};
use crate::problem::{ApiError, Kind};

/// How long the popup may take to open after the sign-in started.
pub const START_WINDOW_SECS: f64 = 120.0;
/// How long a whole sign-in may take, consent at the provider included.
pub const FLOW_WINDOW_SECS: f64 = 600.0;
/// How long one refresh may hold its lease.
pub const REFRESH_LEASE_SECS: f64 = 30.0;

/// Whether `provider` signs in through the gateway's broker (its manifest has an `oauth2` or `github-app` sign-in).
fn offers_oauth(provider: &str) -> bool {
    ls_providers::registry::find(provider)
        .is_some_and(|m| m.auth.iter().any(|a| a.method.is_brokered()))
}

/// The providers with an app at the gateway that sign in with OAuth. Empty with no gateway or no apps.
async fn available(state: &AppState) -> Result<Vec<String>, ApiError> {
    let Some(apps) = state.oauth_apps() else {
        return Ok(Vec::new());
    };
    let providers = apps.providers().await.map_err(|e| {
        tracing::warn!(reason = e.reason(), "gateway OAuth apps unavailable");
        ApiError::new(
            Kind::Unavailable,
            "Locksmith did not say which sign-ins it offers",
        )
    })?;
    Ok(providers.into_iter().filter(|p| offers_oauth(p)).collect())
}

/// The providers a connection can sign in to with OAuth on this install.
#[derive(Debug, Serialize, ToSchema)]
pub struct OAuthAppList {
    /// Provider ids, sorted.
    pub providers: Vec<String>,
}

#[utoipa::path(
    get,
    path = "/v1/integrations/oauth-apps",
    operation_id = "list_integration_oauth_apps",
    tag = "integrations",
    summary = "The providers this install can sign in to with OAuth",
    responses(
        (status = 200, description = "Provider ids", body = OAuthAppList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn oauth_apps(
    State(state): State<AppState>,
    _org: OrgBinding,
) -> Result<Json<OAuthAppList>, ApiError> {
    Ok(Json(OAuthAppList {
        providers: available(&state).await?,
    }))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewOAuthFlow {
    /// A provider with an OAuth sign-in (`GET /v1/integrations/oauth-apps`).
    pub provider: String,
    /// The environment of the project whose seal key the token set is sealed to.
    pub environment_id: Uuid,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewWorkspaceOAuthFlow {
    /// A provider with an OAuth sign-in (`GET /v1/integrations/oauth-apps`).
    pub provider: String,
}

/// A sign-in started: open `start_url` in a popup, then read the flow until it is done.
#[derive(Debug, Serialize, ToSchema)]
pub struct OAuthFlowStarted {
    pub id: Uuid,
    /// The gateway's `/oauth/start` for this sign-in. Opened once, within two minutes.
    pub start_url: String,
    /// Hand it to the popup only: when its page posts `{type: "locksmith-oauth-ready"}`, answer
    /// `{type: "locksmith-oauth-binding", binding}` with `postMessage` to the gateway's origin. The gateway sends the
    /// browser on to the provider only with it, and takes it only from the console's origin, so a start link sent to
    /// someone else goes nowhere. Never put it in a URL.
    pub binding: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub expires_at: OffsetDateTime,
}

/// 32 random bytes, base64url.
pub(super) fn random() -> Result<String, ApiError> {
    let r = ls_crypto::SecretKey32::random()
        .map_err(|_| ApiError::new(Kind::Internal, "no randomness available"))?;
    Ok(B64URL.encode(r.expose()))
}

/// The org a state was made for: its first 16 bytes. The gateway reads it to know which org to ask.
pub(super) fn state_for(org_id: Uuid) -> Result<String, ApiError> {
    let r = ls_crypto::SecretKey32::random()
        .map_err(|_| ApiError::new(Kind::Internal, "no randomness available"))?;
    let mut bytes = Vec::with_capacity(48);
    bytes.extend_from_slice(org_id.as_bytes());
    bytes.extend_from_slice(r.expose());
    Ok(B64URL.encode(bytes))
}

pub(super) fn state_hash(state: &str) -> Vec<u8> {
    Sha256::digest(state.as_bytes()).to_vec()
}

#[utoipa::path(
    post,
    path = "/v1/projects/{project_id}/oauth-flows",
    operation_id = "start_oauth_flow",
    tag = "integrations",
    summary = "Start signing in to another system with OAuth (those who manage the project)",
    params(("project_id" = Uuid, Path, description = "Project id")),
    request_body = NewOAuthFlow,
    responses(
        (status = 201, description = "Started: open `start_url`", body = OAuthFlowStarted),
        CreateErrors,
        (status = 503, description = "No gateway, or it did not answer", body = crate::problem::Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn start_flow(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(project_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<NewOAuthFlow>,
) -> Result<Response, ApiError> {
    begin(
        state,
        org,
        Some((project_id, input.environment_id)),
        input.provider,
    )
    .await
}

#[utoipa::path(
    post,
    path = "/v1/integrations/oauth-flows",
    operation_id = "start_workspace_oauth_flow",
    tag = "integrations",
    summary = "Start signing in to another system with OAuth for a connection with no project (owners and admins)",
    request_body = NewWorkspaceOAuthFlow,
    responses(
        (status = 201, description = "Started: open `start_url`", body = OAuthFlowStarted),
        CreateErrors,
        (status = 503, description = "No gateway, or it did not answer", body = crate::problem::Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn start_workspace_flow(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewWorkspaceOAuthFlow>,
) -> Result<Response, ApiError> {
    org.require(Permission::ConnectionsManage)?;
    begin(state, org, None, input.provider).await
}

/// Starts a sign-in to `provider` whose token set is sealed for `home`, a project's environment, or for the workspace.
async fn begin(
    state: AppState,
    org: OrgBinding,
    home: Option<(Uuid, Uuid)>,
    provider: String,
) -> Result<Response, ApiError> {
    manifest(&provider)?;
    if !offers_oauth(&provider) {
        return Err(ApiError::validation("this provider has no OAuth sign-in"));
    }
    let Some(apps) = state.oauth_apps().cloned() else {
        return Err(ApiError::new(
            Kind::Unavailable,
            "signing in with OAuth needs the gateway, and none is set up (LOCKSMITH_GATEWAY_URL)",
        ));
    };
    if !available(&state).await?.contains(&provider) {
        return Err(ApiError::conflict(
            "no OAuth app for this provider is set up on this install; use a token instead",
        ));
    }
    let org_id = org.org_id;
    let me = org.user;
    let flow_state = state_for(org_id)?;
    let hash = state_hash(&flow_state);
    let verifier = random()?;
    let binding = random()?;
    let binding_hash = state_hash(&binding);
    let provider_id = provider.clone();
    let access = state.access(org);
    let (id, expires_at) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let (project_id, environment_id) = home.unzip();
                require_home_manager(c, &access, org, project_id).await?;
                if let Some((project_id, environment_id)) = home {
                    super::exists_or_404(
                        c,
                        sql::query_scalar("SELECT 1 FROM environments WHERE id = $1 AND project_id = $2")
                            .bind(environment_id)
                            .bind(project_id),
                    )
                    .await?;
                }
                let row = sql::query(
                    "INSERT INTO integration_oauth_flows \
                         (org_id, project_id, environment_id, provider, state_hash, code_verifier, created_by, \
                          binding_hash) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $9) \
                     RETURNING id, created_at + make_interval(secs => $8) AS expires_at",
                )
                .bind(org_id)
                .bind(project_id)
                .bind(environment_id)
                .bind(&provider_id)
                .bind(hash)
                .bind(verifier)
                .bind(me)
                .bind(START_WINDOW_SECS)
                .bind(binding_hash)
                .fetch_one(&mut *c)
                .await?;
                Ok::<_, ApiError>((row.try_get::<Uuid, _>("id")?, utc(&row, "expires_at")?))
            })
        })
        .await?;
    tracing::info!(
        project_id = home.map(|(p, _)| tracing::field::display(p)),
        provider = %provider,
        "oauth sign-in started"
    );
    Ok(created(
        format!("/v1/integrations/oauth-flows/{id}"),
        OAuthFlowStarted {
            id,
            start_url: apps.start_url(&flow_state),
            binding,
            expires_at,
        },
    ))
}

/// How a sign-in went. Never a token.
#[derive(Debug, Serialize, ToSchema)]
pub struct OAuthFlow {
    pub id: Uuid,
    pub provider: String,
    /// `pending`, `done` or `failed`.
    pub status: String,
    /// Why it failed: `denied` (turned down at the provider), `expired`, `exchange` (the provider did not give a
    /// token), `seal`, `store`...
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Once done: the token set, for the connection's sign-in field (`{"credential_ref": ...}`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
    /// Once done, for a sign-in to a saved MCP server (provider `mcp`): the caller's account there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<Uuid>,
    /// Once done, for an MCP server signed in to with Locksmith's own app: where the caller chooses what the app may
    /// reach, such as a GitHub App's repositories.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_url: Option<String>,
}

#[utoipa::path(
    get,
    path = "/v1/integrations/oauth-flows/{flow_id}",
    operation_id = "get_oauth_flow",
    tag = "integrations",
    summary = "How a sign-in with OAuth went (the person who started it)",
    params(("flow_id" = Uuid, Path, description = "Flow id")),
    responses(
        (status = 200, description = "Its status", body = OAuthFlow),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_flow(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(flow_id): ApiPath<Uuid>,
) -> Result<Json<OAuthFlow>, ApiError> {
    let me = org.user;
    let access = state.access(org);
    let flow = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "SELECT project_id, provider, status, reason, credential_id, mcp_account_id, \
                         (SELECT o.install_url FROM mcp_oauth_clients o WHERE o.id = mcp_oauth_client_id) \
                             AS install_url, \
                         created_at < now() - make_interval(secs => $3) AS past \
                     FROM integration_oauth_flows WHERE id = $1 AND created_by IS NOT DISTINCT FROM $2",
                )
                .bind(flow_id)
                .bind(me)
                .bind(FLOW_WINDOW_SECS)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                // A user's own account at an MCP server needs no right but theirs over the flow, checked above.
                let mcp = row.try_get::<String, _>("provider")? == mcp_oauth::PROVIDER;
                if !mcp {
                    require_home_manager(c, &access, org, row.try_get("project_id")?).await?;
                }
                let status: String = row.try_get("status")?;
                let past: bool = row.try_get("past")?;
                let (status, reason) = match status.as_str() {
                    "done" => ("done", None),
                    "failed" => ("failed", row.try_get::<Option<String>, _>("reason")?),
                    _ if past => ("failed", Some("expired".to_owned())),
                    _ => ("pending", None),
                };
                Ok::<_, ApiError>(OAuthFlow {
                    id: flow_id,
                    provider: row.try_get("provider")?,
                    status: status.to_owned(),
                    reason,
                    account_id: (status == "done")
                        .then(|| row.try_get::<Option<Uuid>, _>("mcp_account_id"))
                        .transpose()?
                        .flatten(),
                    install_url: (status == "done")
                        .then(|| row.try_get::<Option<String>, _>("install_url"))
                        .transpose()?
                        .flatten(),
                    credential_ref: (status == "done" && !mcp)
                        .then(|| row.try_get::<Option<Uuid>, _>("credential_id"))
                        .transpose()?
                        .flatten()
                        .map(crate::public_id::to_ref),
                })
            })
        })
        .await?;
    Ok(Json(flow))
}

// ---- the gateway's side ----

/// The state the popup carried back to the gateway.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FlowState {
    #[schema(max_length = 128)]
    pub state: String,
}

/// The state and the binding the console handed the popup.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FlowOpen {
    #[schema(max_length = 128)]
    pub state: String,
    #[schema(max_length = 128)]
    pub binding: String,
}

/// What the gateway sends the browser to the provider with.
#[derive(Debug, Serialize, ToSchema)]
pub struct FlowStart {
    pub flow_id: Uuid,
    pub provider: String,
    /// PKCE `S256` challenge of the flow's verifier.
    pub code_challenge: String,
    /// For the provider `mcp`: the server, and the client to use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp: Option<mcp_oauth::McpFlow>,
}

fn checked_state(s: &FlowState) -> Result<Vec<u8>, ApiError> {
    if s.state.is_empty() || s.state.len() > 128 {
        return Err(ApiError::validation("`state` is not a sign-in's state"));
    }
    Ok(state_hash(&s.state))
}

#[utoipa::path(
    post,
    path = "/internal/v1/oauth-flows/start",
    operation_id = "start_oauth_flow_internal",
    tag = "internal",
    summary = "A sign-in's popup opened: its provider and PKCE challenge, once (gateway only)",
    params(("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for")),
    request_body = FlowOpen,
    responses(
        (status = 200, description = "Where to send the browser", body = FlowStart),
        (status = 404, description = "No such sign-in waiting in this org"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn internal_start(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<FlowOpen>,
) -> Result<Json<FlowStart>, ApiError> {
    let hash = checked_state(&FlowState { state: input.state })?;
    if input.binding.is_empty() || input.binding.len() > 128 {
        return Err(ApiError::validation("`binding` is not a sign-in's binding"));
    }
    let binding = state_hash(&input.binding);
    let start = state
        .db()
        .with_org(org.org_id, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "UPDATE integration_oauth_flows SET status = 'started' \
                     WHERE state_hash = $1 AND binding_hash = $3 AND status = 'created' \
                       AND created_at > now() - make_interval(secs => $2) \
                     RETURNING id, provider, code_verifier",
                )
                .bind(hash)
                .bind(START_WINDOW_SECS)
                .bind(binding)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let verifier: String = row.try_get("code_verifier")?;
                let flow_id = row.try_get("id")?;
                Ok::<_, ApiError>(FlowStart {
                    flow_id,
                    mcp: mcp_oauth::flow_view(c, flow_id).await?,
                    provider: row.try_get("provider")?,
                    code_challenge: B64URL.encode(Sha256::digest(verifier.as_bytes())),
                })
            })
        })
        .await?;
    tracing::info!(flow_id = %start.flow_id, "oauth sign-in sent to the provider");
    Ok(Json(start))
}

/// What the gateway exchanges the code with.
#[derive(Debug, Serialize, ToSchema)]
pub struct FlowExchange {
    pub flow_id: Uuid,
    pub provider: String,
    /// The environment the token set is sealed for; the org's id for the workspace's own key.
    pub environment_id: Uuid,
    /// PKCE verifier (RFC 7636), for the token request only.
    pub code_verifier: String,
    /// For the provider `mcp`: the server, and the client the browser was sent on with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp: Option<mcp_oauth::McpFlow>,
}

#[utoipa::path(
    post,
    path = "/internal/v1/oauth-flows/exchange",
    operation_id = "exchange_oauth_flow",
    tag = "internal",
    summary = "The provider sent a sign-in back: what to exchange its code with, once (gateway only)",
    params(("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for")),
    request_body = FlowState,
    responses(
        (status = 200, description = "The flow and its verifier", body = FlowExchange),
        (status = 404, description = "No such sign-in at the provider in this org"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn internal_exchange(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<FlowState>,
) -> Result<Json<FlowExchange>, ApiError> {
    let hash = checked_state(&input)?;
    let out = state
        .db()
        .with_org(org.org_id, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "UPDATE integration_oauth_flows SET status = 'exchanging' \
                     WHERE state_hash = $1 AND status = 'started' \
                       AND created_at > now() - make_interval(secs => $2) \
                     RETURNING id, provider, COALESCE(environment_id, org_id) AS environment_id, code_verifier",
                )
                .bind(hash)
                .bind(FLOW_WINDOW_SECS)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let flow_id = row.try_get("id")?;
                Ok::<_, ApiError>(FlowExchange {
                    flow_id,
                    mcp: mcp_oauth::flow_view(c, flow_id).await?,
                    provider: row.try_get("provider")?,
                    environment_id: row.try_get("environment_id")?,
                    code_verifier: row.try_get("code_verifier")?,
                })
            })
        })
        .await?;
    Ok(Json(out))
}

/// A token set the gateway sealed: the A0-7 payload under a fresh data key bound to `credential_id` and version 1,
/// and that key sealed to the environment's active X-Wing key `key_id`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SealedTokenSet {
    pub credential_id: Uuid,
    pub key_id: Uuid,
    /// base64
    #[schema(max_length = 100000)]
    pub ciphertext: String,
    /// base64
    #[schema(max_length = 1600)]
    pub wrapped_dek: String,
}

/// How the gateway's exchange ended: a sealed token set, or a fixed reason.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FlowResult {
    #[serde(default)]
    pub token_set: Option<SealedTokenSet>,
    /// `denied`, `exchange`, `seal`... (lowercase letters and `_`).
    #[serde(default)]
    pub reason: Option<String>,
}

/// Stores a sealed token set as `integration_credentials` row of `project_id`, for `provider`, after checking it is
/// sealed to the environment's active key and the id is fresh. With neither, it is the workspace's, sealed to its key.
pub(super) async fn store_token_set(
    c: &mut PgConnection,
    org_id: Uuid,
    project_id: Option<Uuid>,
    environment_id: Option<Uuid>,
    provider: &str,
    created_by: Option<Uuid>,
    t: SealedTokenSet,
) -> Result<Uuid, ApiError> {
    let sealed = super::sealed::check(super::sealed::NewSealedVersion {
        version: 1,
        key_ref: crate::public_id::to_ref(t.key_id),
        ciphertext: t.ciphertext,
        wrapped_dek: t.wrapped_dek,
        service: None,
    })?;
    if t.credential_id.is_nil() {
        return Err(ApiError::validation("`credential_id` is not a fresh id"));
    }
    let active = super::reseal::active_xwing(c, environment_id.unwrap_or(org_id))
        .await?
        .map(|k| k.key_id);
    if active != Some(sealed.key_id) {
        return Err(ApiError::conflict("the environment's seal key changed"));
    }
    let taken: bool = sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM secrets WHERE id = $1) \
             OR EXISTS (SELECT 1 FROM integration_credentials WHERE id = $1)",
    )
    .bind(t.credential_id)
    .fetch_one(&mut *c)
    .await?;
    if taken {
        return Err(ApiError::conflict("`credential_id` is taken"));
    }
    sql::query(
        "INSERT INTO integration_credentials \
             (id, org_id, project_id, environment_id, ciphertext, wrapped_dek, key_id, created_by, provider) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(t.credential_id)
    .bind(org_id)
    .bind(project_id)
    .bind(environment_id)
    .bind(sealed.ciphertext)
    .bind(sealed.wrapped_dek)
    .bind(format!("seal:{}", sealed.key_id))
    .bind(created_by)
    .bind(provider)
    .execute(&mut *c)
    .await?;
    Ok(t.credential_id)
}

fn is_reason(s: &str) -> bool {
    crate::integration_check::is_reason(s)
}

#[utoipa::path(
    put,
    path = "/internal/v1/oauth-flows/{flow_id}",
    operation_id = "finish_oauth_flow",
    tag = "internal",
    summary = "Store a sign-in's sealed token set, or why it failed (gateway only)",
    params(
        ("flow_id" = Uuid, Path, description = "Flow id"),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    request_body = FlowResult,
    responses(
        (status = 204, description = "Stored"),
        (status = 404, description = "No such sign-in being exchanged in this org"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn internal_finish(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(flow_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<FlowResult>,
) -> Result<StatusCode, ApiError> {
    let org_id = org.org_id;
    let outcome = match (&input.token_set, &input.reason) {
        (Some(_), None) => "done",
        (None, Some(r)) if is_reason(r) => "failed",
        _ => return Err(ApiError::validation("give `token_set` or a `reason`")),
    };
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "SELECT project_id, environment_id, provider, created_by FROM integration_oauth_flows \
                     WHERE id = $1 AND (status = 'exchanging' OR ($3 AND status = 'started' AND provider = $4)) \
                       AND created_at > now() - make_interval(secs => $2) FOR UPDATE",
                )
                .bind(flow_id)
                .bind(FLOW_WINDOW_SECS)
                // An MCP sign-in can fail before the browser leaves: no authorization server, no registration.
                .bind(outcome == "failed")
                .bind(mcp_oauth::PROVIDER)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let mcp = row.try_get::<String, _>("provider")? == mcp_oauth::PROVIDER;
                let credential = match input.token_set {
                    Some(t) => Some(
                        store_token_set(
                            c,
                            org_id,
                            row.try_get("project_id")?,
                            row.try_get("environment_id")?,
                            &row.try_get::<String, _>("provider")?,
                            row.try_get("created_by")?,
                            t,
                        )
                        .await?,
                    ),
                    None => None,
                };
                sql::query(
                    "UPDATE integration_oauth_flows SET status = $2, reason = $3, credential_id = $4, \
                         code_verifier = '', finished_at = now() WHERE id = $1",
                )
                .bind(flow_id)
                .bind(outcome)
                .bind(&input.reason)
                .bind(credential)
                .execute(&mut *c)
                .await?;
                if mcp {
                    match credential {
                        Some(id) => mcp_oauth::signed_in(c, org_id, flow_id, id).await?,
                        None if input.reason.as_deref() == Some("client_refused") => {
                            mcp_oauth::forget_client(c, flow_id).await?;
                        }
                        None => {}
                    }
                }
                if let Some(user) = row.try_get("created_by")? {
                    live::note_user(org_id, user, Topic::Connect);
                }
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    tracing::info!(flow_id = %flow_id, outcome, "oauth sign-in finished");
    Ok(StatusCode::NO_CONTENT)
}

/// The token set a run signed in with.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RefreshAsk {
    pub credential_ref: String,
    /// The run that held the lease could not refresh: give the lease up so the next run tries at once (and fails
    /// with the real reason) rather than waiting it out. Answers `released`.
    #[serde(default)]
    pub release: bool,
}

/// Whether the run may refresh: `granted` (it holds the lease for 30 seconds; seal the new token set to
/// `environment_id`), `busy` (another run is refreshing: ask again shortly), or `replaced` (another run refreshed:
/// sign in with `credential_ref`). `released` answers a `release`.
#[derive(Debug, Serialize, ToSchema)]
pub struct RefreshLease {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment_id: Option<Uuid>,
}

/// The OAuth connection's sign-in, `404` for none in this org.
async fn oauth_sign_in(
    c: &mut PgConnection,
    connection_id: Uuid,
) -> Result<BTreeMap<String, CredentialRef>, ApiError> {
    let creds: Option<String> = sql::query_scalar(
        "SELECT credentials::text FROM integration_connections WHERE id = $1 AND auth_method = 'oauth2'",
    )
    .bind(connection_id)
    .fetch_optional(&mut *c)
    .await?;
    let creds = creds.ok_or_else(ApiError::not_found)?;
    serde_json::from_str(&creds)
        .map_err(|_| ApiError::new(Kind::Internal, "a connection's sign-in does not read"))
}

fn names(creds: &BTreeMap<String, CredentialRef>, r: &str) -> bool {
    creds
        .values()
        .any(|c| c.credential_ref.as_deref() == Some(r))
}

#[utoipa::path(
    post,
    path = "/internal/v1/connections/{connection_id}/oauth-refresh",
    operation_id = "lease_oauth_refresh",
    tag = "internal",
    summary = "Ask to refresh an OAuth connection's expired access token (gateway only)",
    params(
        ("connection_id" = Uuid, Path, description = "Connection id"),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    request_body = RefreshAsk,
    responses(
        (status = 200, description = "Granted, busy or replaced", body = RefreshLease),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn refresh_lease(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(connection_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<RefreshAsk>,
) -> Result<Json<RefreshLease>, ApiError> {
    let lease = state
        .db()
        .with_org(org.org_id, move |c| {
            Box::pin(async move {
                lock_connection(c, connection_id).await?;
                let creds = oauth_sign_in(c, connection_id).await?;
                if !names(&creds, &input.credential_ref) {
                    return Ok::<_, ApiError>(RefreshLease {
                        status: "replaced".into(),
                        credential_ref: creds.values().find_map(|c| c.credential_ref.clone()),
                        environment_id: None,
                    });
                }
                if input.release {
                    sql::query(
                        "UPDATE integration_connections SET refresh_lease_until = NULL WHERE id = $1",
                    )
                    .bind(connection_id)
                    .execute(&mut *c)
                    .await?;
                    return Ok(RefreshLease {
                        status: "released".into(),
                        credential_ref: None,
                        environment_id: None,
                    });
                }
                let old = credential_id(&input.credential_ref)
                    .ok_or_else(|| ApiError::validation("`credential_ref` is not a ref"))?;
                let environment_id: Uuid = sql::query_scalar(
                    "SELECT COALESCE(environment_id, org_id) FROM integration_credentials \
                     WHERE id = $1 AND provider IS NOT NULL",
                )
                .bind(old)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let granted = sql::query(
                    "UPDATE integration_connections \
                     SET refresh_lease_until = now() + make_interval(secs => $2) \
                     WHERE id = $1 AND (refresh_lease_until IS NULL OR refresh_lease_until < now())",
                )
                .bind(connection_id)
                .bind(REFRESH_LEASE_SECS)
                .execute(&mut *c)
                .await?
                .rows_affected()
                    == 1;
                Ok(RefreshLease {
                    status: if granted { "granted" } else { "busy" }.into(),
                    credential_ref: None,
                    environment_id: granted.then_some(environment_id),
                })
            })
        })
        .await?;
    Ok(Json(lease))
}

/// A refreshed token set, to take the place of `replaces` in the connection's sign-in.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RefreshedTokenSet {
    pub replaces: String,
    pub token_set: SealedTokenSet,
}

#[utoipa::path(
    put,
    path = "/internal/v1/connections/{connection_id}/oauth-credential",
    operation_id = "store_refreshed_oauth_credential",
    tag = "internal",
    summary = "Store an OAuth connection's refreshed token set (gateway only)",
    params(
        ("connection_id" = Uuid, Path, description = "Connection id"),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    request_body = RefreshedTokenSet,
    responses(
        (status = 204, description = "The connection signs in with it from now on"),
        (status = 409, description = "The connection no longer signs in with `replaces`"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn store_refreshed(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(connection_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<RefreshedTokenSet>,
) -> Result<StatusCode, ApiError> {
    let org_id = org.org_id;
    let old = credential_id(&input.replaces)
        .ok_or_else(|| ApiError::validation("`replaces` is not a ref"))?;
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                lock_connection(c, connection_id).await?;
                let mut creds = oauth_sign_in(c, connection_id).await?;
                if !names(&creds, &input.replaces) {
                    return Err(ApiError::conflict("the connection signs in with another token set now"));
                }
                let row = sql::query(
                    "SELECT project_id, environment_id, provider, created_by FROM integration_credentials \
                     WHERE id = $1 AND provider IS NOT NULL",
                )
                .bind(old)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let new = store_token_set(
                    c,
                    org_id,
                    row.try_get("project_id")?,
                    row.try_get("environment_id")?,
                    &row.try_get::<String, _>("provider")?,
                    row.try_get("created_by")?,
                    input.token_set,
                )
                .await?;
                let new_ref = crate::public_id::to_ref(new);
                for cr in creds.values_mut() {
                    if cr.credential_ref.as_deref() == Some(input.replaces.as_str()) {
                        cr.credential_ref = Some(new_ref.clone());
                    }
                }
                let json = serde_json::to_string(&creds)
                    .map_err(|_| ApiError::new(Kind::Internal, "could not store the sign-in"))?;
                sql::query(
                    "UPDATE integration_connections SET credentials = $2::jsonb, refresh_lease_until = NULL \
                     WHERE id = $1",
                )
                .bind(connection_id)
                .bind(json)
                .execute(&mut *c)
                .await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    tracing::info!(connection_id = %connection_id, "oauth token set refreshed");
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_state_starts_with_its_org_and_is_hashed() {
        let org = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000a1);
        let s = state_for(org).unwrap();
        let bytes = B64URL.decode(s.as_bytes()).unwrap();
        assert_eq!(bytes.len(), 48);
        assert_eq!(&bytes[..16], org.as_bytes());
        assert_ne!(s, state_for(org).unwrap());
        assert_eq!(state_hash(&s).len(), 32);
        assert!(
            checked_state(&FlowState {
                state: String::new()
            })
            .is_err()
        );
        assert!(
            checked_state(&FlowState {
                state: "x".repeat(129)
            })
            .is_err()
        );
    }

    #[test]
    fn gitlab_and_bitbucket_offer_oauth() {
        assert!(offers_oauth("gitlab"));
        assert!(offers_oauth("bitbucket"));
        assert!(!offers_oauth("render"));
        assert!(!offers_oauth("no-such-provider"));
    }
}
