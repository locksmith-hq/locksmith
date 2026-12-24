//! OAuth sign-in to MCP servers (migration 0157): each user signs in to a server with their own accounts, several if
//! they want, and the agents they connected use those accounts and nobody else's.
//!
//! - `POST /v1/mcp-servers/oauth-flows`: an owner or admin starts signing in to a server they are adding (or whose
//!   sign-in they are changing), by its address or its catalog entry. The server is then saved with
//!   `credential: {auth: "oauth", flow_id}`, and the sign-in becomes that person's own first account.
//! - `POST /v1/mcp-servers/{server_id}/accounts/oauth-flows`: any member adds an account of theirs to a saved server,
//!   or signs in again to one they have.
//! - `GET`, `PATCH`, `DELETE /v1/mcp-servers/{server_id}/accounts...`: the caller's own accounts, never another
//!   user's, not even for an admin. `PUT .../agents/{agent_id}/account` picks the account one of their agents uses;
//!   any other agent of theirs uses the default account.
//!
//! The popup and its steps are the integrations' (`integration_oauth.rs`), with the provider `mcp`. What differs is
//! where the client comes from: the gateway discovers the server's authorization server and registers there
//! (`PUT /internal/v1/oauth-flows/{flow_id}/mcp-client`) instead of using an app from its settings.
//!
//! No token or client secret reaches this API in the clear: it keeps what the gateway (or the admin's browser) sealed
//! to the workspace's key, and nothing here answers a user with one.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use ls_audit::kind;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath};
use super::integration_oauth::{
    FLOW_WINDOW_SECS, OAuthFlowStarted, REFRESH_LEASE_SECS, RefreshAsk, RefreshLease,
    RefreshedTokenSet, START_WINDOW_SECS, SealedTokenSet, random, state_for, state_hash,
    store_token_set,
};
use super::integrations::{credential_id, names_token};
use super::mcp_servers::{McpServer, ServerAuth, caller_of, load_server, open_to_me, server_url};
use super::responses::{
    CreateErrors, DeleteErrors, InternalReadErrors, InternalWriteErrors, ListErrors, WriteErrors,
};
use super::{created, utc};
use crate::app::AppState;
use crate::audit;
use crate::auth::{OrgBinding, ServiceOrgBinding};
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, PgRow, Row};
use crate::live::{self, Topic};
use crate::problem::{ApiError, Kind};

/// The provider of an MCP server's sign-in, in `integration_oauth_flows` and `integration_credentials`. No manifest
/// has this id, so no connection ever offers or names one.
pub const PROVIDER: &str = "mcp";
/// Most accounts one user keeps at one server.
pub const MAX_ACCOUNTS: i64 = 20;
/// How long a finished sign-in may wait for its server to be saved. Shorter than [`UNCLAIMED_SECS`].
const CLAIM_WINDOW_SECS: f64 = 3000.0;
/// How long a token set or client secret nothing names is kept.
const UNCLAIMED_SECS: f64 = 3600.0;

// ---------------------------------------------------------------------------------------------------------------
// Starting a sign-in

/// Locksmith as an admin registered it at the vendor by hand, for a server that registers no client by itself.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpManualClient {
    #[schema(max_length = 2048)]
    pub client_id: String,
    /// The client's secret, stored sealed first (`POST /v1/integrations/credentials`). Leave out for a public client.
    #[serde(default)]
    pub secret_ref: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewMcpSignIn {
    /// A catalog entry, or the server's `url`.
    #[serde(default)]
    pub catalog_key: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub client: Option<McpManualClient>,
}

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewMcpAccountSignIn {
    /// What to call the new account; "Account", "Account 2"... without one.
    #[serde(default)]
    #[schema(max_length = 60)]
    pub name: Option<String>,
    /// One of the caller's accounts at this server, to sign in to it again.
    #[serde(default)]
    pub account_id: Option<Uuid>,
}

/// What a sign-in is for.
enum Ask {
    New {
        url: String,
        client: Option<McpManualClient>,
    },
    Account {
        server_id: Uuid,
        input: NewMcpAccountSignIn,
    },
}

fn signed_in_user(org: &OrgBinding) -> Result<Uuid, ApiError> {
    org.user.ok_or_else(|| {
        ApiError::validation("an account at an MCP server belongs to a user: sign in as one")
    })
}

fn account_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 60 || name.chars().any(char::is_control) {
        return Err(ApiError::validation("`name` must be 1 to 60 characters"));
    }
    Ok(name.to_owned())
}

#[utoipa::path(
    post,
    path = "/v1/mcp-servers/oauth-flows",
    operation_id = "start_mcp_server_oauth_flow",
    tag = "mcp",
    summary = "Start signing in with OAuth to an MCP server being connected (owners and admins)",
    request_body = NewMcpSignIn,
    responses(
        (status = 201, description = "Started: open `start_url`, then read the flow (`GET /v1/integrations/oauth-flows/{flow_id}`)", body = OAuthFlowStarted),
        CreateErrors,
        (status = 503, description = "No gateway, or it did not answer", body = crate::problem::Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn start_server_flow(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewMcpSignIn>,
) -> Result<Response, ApiError> {
    org.require(Permission::McpServers)?;
    let url = match (input.catalog_key, input.url) {
        (Some(key), None) => crate::mcp_catalog::find(&key)
            .ok_or_else(|| ApiError::validation("`catalog_key` is not in the catalog"))?
            .url
            .to_owned(),
        (None, Some(url)) => url,
        _ => return Err(ApiError::validation("give a `catalog_key` or a `url`")),
    };
    server_url(&url)?;
    if let Some(c) = &input.client
        && (c.client_id.trim().is_empty()
            || c.client_id.len() > 2048
            || c.client_id.chars().any(char::is_control))
    {
        return Err(ApiError::validation(
            "`client.client_id` must be 1 to 2048 characters",
        ));
    }
    begin(
        state,
        org,
        Ask::New {
            url,
            client: input.client,
        },
    )
    .await
}

#[utoipa::path(
    post,
    path = "/v1/mcp-servers/{server_id}/accounts/oauth-flows",
    operation_id = "start_mcp_account_oauth_flow",
    tag = "mcp",
    summary = "Start signing in to an MCP server with an account of yours",
    params(("server_id" = String, Path, description = "Server id")),
    request_body = NewMcpAccountSignIn,
    responses(
        (status = 201, description = "Started: open `start_url`, then read the flow (`GET /v1/integrations/oauth-flows/{flow_id}`)", body = OAuthFlowStarted),
        CreateErrors,
        (status = 503, description = "No gateway, or it did not answer", body = crate::problem::Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn start_account_flow(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<NewMcpAccountSignIn>,
) -> Result<Response, ApiError> {
    if input.name.is_some() && input.account_id.is_some() {
        return Err(ApiError::validation(
            "give a `name` for a new account or an `account_id` to sign in to again, not both",
        ));
    }
    begin(state, org, Ask::Account { server_id, input }).await
}

/// The flow row's columns that say what an MCP sign-in is for.
#[derive(Default)]
struct Plan {
    url: String,
    server_id: Option<Uuid>,
    account_id: Option<Uuid>,
    name: Option<String>,
    client: Option<Uuid>,
    manual_id: Option<String>,
    manual_credential: Option<Uuid>,
}

async fn begin(state: AppState, org: OrgBinding, ask: Ask) -> Result<Response, ApiError> {
    let me = signed_in_user(&org)?;
    let Some(apps) = state.oauth_apps().cloned() else {
        return Err(ApiError::new(
            Kind::Unavailable,
            "signing in with OAuth needs the gateway, and none is set up (LOCKSMITH_GATEWAY_URL)",
        ));
    };
    let offered = apps.providers().await.map_err(|e| {
        tracing::warn!(reason = e.reason(), "gateway OAuth apps unavailable");
        ApiError::new(
            Kind::Unavailable,
            "Locksmith did not say whether it can sign in with OAuth: try again",
        )
    })?;
    if !offered.iter().any(|p| p == PROVIDER) {
        return Err(ApiError::conflict(
            "the gateway cannot sign in with OAuth: it needs its public address (LOCKSMITH_GATEWAY_PUBLIC_URL)",
        ));
    }
    let org_id = org.org_id;
    let flow_state = state_for(org_id)?;
    let hash = state_hash(&flow_state);
    let verifier = random()?;
    let binding = random()?;
    let binding_hash = state_hash(&binding);
    let (id, expires_at) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                drop_unclaimed(c).await?;
                let plan = match ask {
                    Ask::New { url, client } => plan_new(c, me, url, client).await?,
                    Ask::Account { server_id, input } => {
                        plan_account(c, &org, me, server_id, input).await?
                    }
                };
                let row = sql::query(
                    "INSERT INTO integration_oauth_flows \
                         (org_id, provider, state_hash, code_verifier, created_by, binding_hash, mcp_url, \
                          mcp_server_id, mcp_account_id, mcp_account_name, mcp_oauth_client_id, \
                          mcp_manual_client_id, mcp_manual_credential_id) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
                     RETURNING id, created_at + make_interval(secs => $14) AS expires_at",
                )
                .bind(org_id)
                .bind(PROVIDER)
                .bind(hash)
                .bind(verifier)
                .bind(me)
                .bind(binding_hash)
                .bind(plan.url)
                .bind(plan.server_id)
                .bind(plan.account_id)
                .bind(plan.name)
                .bind(plan.client)
                .bind(plan.manual_id)
                .bind(plan.manual_credential)
                .bind(START_WINDOW_SECS)
                .fetch_one(&mut *c)
                .await?;
                Ok::<_, ApiError>((row.try_get::<Uuid, _>("id")?, utc(&row, "expires_at")?))
            })
        })
        .await?;
    tracing::info!(flow_id = %id, "mcp oauth sign-in started");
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

async fn plan_new(
    c: &mut PgConnection,
    me: Uuid,
    url: String,
    client: Option<McpManualClient>,
) -> Result<Plan, ApiError> {
    let mut plan = Plan {
        url,
        ..Plan::default()
    };
    if let Some(m) = client {
        plan.manual_id = Some(m.client_id.trim().to_owned());
        if let Some(r) = m.secret_ref {
            let bad =
                || ApiError::validation("`client.secret_ref` is not a secret you just stored");
            let id = credential_id(&r).ok_or_else(bad)?;
            // From now on it is this sign-in's: a connection names only credentials with no provider or its own.
            let named = names_token("n.credentials");
            let taken = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
                "UPDATE integration_credentials t SET provider = $3 \
                 WHERE t.id = $1 AND t.created_by = $2 AND t.project_id IS NULL \
                   AND (t.provider IS NULL OR t.provider = $3) \
                   AND NOT EXISTS (SELECT 1 FROM integration_connections n WHERE n.org_id = t.org_id AND {named}) \
                   AND NOT EXISTS (SELECT 1 FROM mcp_server_accounts a WHERE a.credential_id = t.id) \
                   AND NOT EXISTS (SELECT 1 FROM mcp_oauth_clients o WHERE o.secret_credential_id = t.id)"
            )))
            .bind(id)
            .bind(me)
            .bind(PROVIDER)
            .execute(&mut *c)
            .await?;
            if taken.rows_affected() != 1 {
                return Err(bad());
            }
            plan.manual_credential = Some(id);
        }
    }
    Ok(plan)
}

async fn plan_account(
    c: &mut PgConnection,
    org: &OrgBinding,
    me: Uuid,
    server_id: Uuid,
    input: NewMcpAccountSignIn,
) -> Result<Plan, ApiError> {
    let server = oauth_server(c, server_id).await?;
    if open_to_me(c, org, &[&server]).await?.is_empty() {
        return Err(ApiError::new(
            Kind::PolicyDenied,
            "No access rule lets your agents use this server. Ask a workspace owner or admin.",
        ));
    }
    let name = input.name.as_deref().map(account_name).transpose()?;
    if let Some(id) = input.account_id {
        own_account(c, me, server_id, id).await?;
    } else {
        room_for_one(c, me, server_id).await?;
        if let Some(name) = &name
            && name_taken(c, me, server_id, name, None).await?
        {
            return Err(name_conflict());
        }
    }
    let client: Option<Uuid> = sql::query_scalar(
        "SELECT id FROM (SELECT id, expires_at FROM mcp_oauth_clients WHERE server_id = $1 \
                         ORDER BY created_at DESC, id DESC LIMIT 1) newest \
         WHERE expires_at IS NULL OR expires_at > now()",
    )
    .bind(server_id)
    .fetch_optional(&mut *c)
    .await?;
    Ok(Plan {
        url: server.url,
        server_id: Some(server_id),
        account_id: input.account_id,
        name,
        client,
        ..Plan::default()
    })
}

/// Deletes the clients and sealed values of sign-ins whose server was never saved.
async fn drop_unclaimed(c: &mut PgConnection) -> Result<(), ApiError> {
    sql::query(
        "DELETE FROM mcp_oauth_clients \
         WHERE server_id IS NULL AND created_at < now() - make_interval(secs => $1)",
    )
    .bind(UNCLAIMED_SECS)
    .execute(&mut *c)
    .await?;
    sql::query(
        "DELETE FROM integration_credentials t \
         WHERE t.provider = $2 AND t.created_at < now() - make_interval(secs => $1) \
           AND NOT EXISTS (SELECT 1 FROM mcp_server_accounts a WHERE a.credential_id = t.id) \
           AND NOT EXISTS (SELECT 1 FROM mcp_oauth_clients o WHERE o.secret_credential_id = t.id)",
    )
    .bind(UNCLAIMED_SECS)
    .bind(PROVIDER)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// The server, when its users sign in to it with OAuth.
async fn oauth_server(c: &mut PgConnection, server_id: Uuid) -> Result<McpServer, ApiError> {
    let server = load_server(c, server_id, false).await?;
    if server.auth != ServerAuth::Oauth {
        return Err(ApiError::conflict(
            "that server does not sign its users in with OAuth",
        ));
    }
    Ok(server)
}

// ---------------------------------------------------------------------------------------------------------------
// A user's accounts

/// Whether an account works.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpAccountStatus {
    Connected,
    /// The server no longer takes its sign-in (revoked or ended): sign in again.
    NeedsSignIn,
}

/// How the caller stands with a server whose users sign in with OAuth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpMySignIn {
    /// The caller's default account works.
    Connected,
    /// The caller's default account, which their agents use unless another is picked, needs a new sign-in.
    NeedsSignIn,
    /// The caller has no account here: their agents cannot use the server.
    NotConnected,
    /// No access rule or default lets the caller's agents use the server, so there is nothing to sign in for.
    NoAccess,
}

/// One of the caller's accounts at a server. Never a token.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpAccount {
    pub id: Uuid,
    pub name: String,
    /// The account the caller's agents use when none is picked for them.
    pub is_default: bool,
    pub status: McpAccountStatus,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub signed_in_at: OffsetDateTime,
    /// Where the caller chooses what Locksmith's app may reach there, such as a GitHub App's repositories.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_url: Option<String>,
}

/// One of the caller's agents, and the account picked for it.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpAccountAgent {
    pub agent_id: Uuid,
    pub name: String,
    /// `null`: it uses the default account.
    #[schema(required = true)]
    pub account_id: Option<Uuid>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct McpAccountList {
    /// The default first, then by name.
    pub items: Vec<McpAccount>,
    /// The agents the caller connected, by name.
    pub agents: Vec<McpAccountAgent>,
}

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpAccountPatch {
    #[serde(default)]
    #[schema(max_length = 60)]
    pub name: Option<String>,
    /// `true` makes it the default. To stop it being the default, make another one the default.
    #[serde(default)]
    pub is_default: Option<bool>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpAccountChoice {
    /// One of the caller's accounts at the server; `null` for the default one.
    #[schema(required = true)]
    pub account_id: Option<Uuid>,
}

fn account_from_row(r: &PgRow) -> Result<McpAccount, ApiError> {
    let status: String = r.try_get("status")?;
    Ok(McpAccount {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        is_default: r.try_get("is_default")?,
        status: if status == "connected" {
            McpAccountStatus::Connected
        } else {
            McpAccountStatus::NeedsSignIn
        },
        signed_in_at: utc(r, "signed_in_at")?,
        install_url: r.try_get("install_url")?,
    })
}

/// What [`account_from_row`] reads, from `mcp_server_accounts a`.
macro_rules! account_columns {
    () => {
        "a.id, a.name, a.is_default, a.status, a.signed_in_at, \
         (SELECT o.install_url FROM mcp_oauth_clients o WHERE o.id = a.client_id) AS install_url"
    };
}

fn name_conflict() -> ApiError {
    ApiError::conflict("you have an account with that name at this server")
}

async fn name_taken(
    c: &mut PgConnection,
    me: Uuid,
    server_id: Uuid,
    name: &str,
    except: Option<Uuid>,
) -> Result<bool, ApiError> {
    Ok(sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM mcp_server_accounts \
         WHERE server_id = $1 AND user_id = $2 AND name = $3 AND id IS DISTINCT FROM $4)",
    )
    .bind(server_id)
    .bind(me)
    .bind(name)
    .bind(except)
    .fetch_one(c)
    .await?)
}

async fn room_for_one(c: &mut PgConnection, me: Uuid, server_id: Uuid) -> Result<(), ApiError> {
    let count: i64 = sql::query_scalar(
        "SELECT count(*) FROM mcp_server_accounts WHERE server_id = $1 AND user_id = $2",
    )
    .bind(server_id)
    .bind(me)
    .fetch_one(c)
    .await?;
    if count >= MAX_ACCOUNTS {
        return Err(ApiError::conflict(format!(
            "a user keeps at most {MAX_ACCOUNTS} accounts at one server"
        )));
    }
    Ok(())
}

/// The caller's own account, locked, or `404`: another user's looks like one that does not exist.
async fn own_account(
    c: &mut PgConnection,
    me: Uuid,
    server_id: Uuid,
    account_id: Uuid,
) -> Result<McpAccount, ApiError> {
    let row = sql::query(concat!(
        "SELECT ",
        account_columns!(),
        " FROM mcp_server_accounts a \
         WHERE a.id = $1 AND a.server_id = $2 AND a.user_id = $3 FOR UPDATE"
    ))
    .bind(account_id)
    .bind(server_id)
    .bind(me)
    .fetch_optional(c)
    .await?
    .ok_or_else(ApiError::not_found)?;
    account_from_row(&row)
}

/// Says on each OAuth server how the signed-in user stands with it.
pub(super) async fn mark_mine(
    c: &mut PgConnection,
    org: &OrgBinding,
    servers: &mut [McpServer],
) -> Result<(), ApiError> {
    let Some(user) = org.user else { return Ok(()) };
    let oauth: Vec<&McpServer> = servers
        .iter()
        .filter(|s| s.auth == ServerAuth::Oauth)
        .collect();
    if oauth.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = oauth.iter().map(|s| s.id).collect();
    let open = open_to_me(c, org, &oauth).await?;
    let mine: BTreeMap<Uuid, bool> = sql::query_as::<_, (Uuid, bool)>(
        "SELECT server_id, bool_or(status = 'connected' AND is_default) FROM mcp_server_accounts \
         WHERE user_id = $1 AND server_id = ANY($2) GROUP BY server_id",
    )
    .bind(user)
    .bind(&ids)
    .fetch_all(c)
    .await?
    .into_iter()
    .collect();
    for s in servers.iter_mut().filter(|s| s.auth == ServerAuth::Oauth) {
        s.my_sign_in = Some(match mine.get(&s.id) {
            _ if !open.contains(&s.id) => McpMySignIn::NoAccess,
            Some(true) => McpMySignIn::Connected,
            Some(false) => McpMySignIn::NeedsSignIn,
            None => McpMySignIn::NotConnected,
        });
    }
    Ok(())
}

#[utoipa::path(
    get,
    path = "/v1/mcp-servers/{server_id}/accounts",
    operation_id = "list_mcp_accounts",
    tag = "mcp",
    summary = "Your accounts at an MCP server, and which of your agents use them",
    params(("server_id" = String, Path, description = "Server id")),
    responses(
        (status = 200, description = "The caller's own accounts only", body = McpAccountList),
        (status = 404, description = "No such server", body = crate::problem::Problem, content_type = "application/problem+json"),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_accounts(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
) -> Result<Json<McpAccountList>, ApiError> {
    let list = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                load_server(c, server_id, false).await?;
                let Some(me) = org.user else {
                    return Ok(McpAccountList {
                        items: Vec::new(),
                        agents: Vec::new(),
                    });
                };
                let items = sql::query(
                    concat!(
"SELECT ",
account_columns!(),
" FROM mcp_server_accounts a \
                     WHERE a.server_id = $1 AND a.user_id = $2 ORDER BY a.is_default DESC, a.name"),
                )
                .bind(server_id)
                .bind(me)
                .fetch_all(&mut *c)
                .await?
                .iter()
                .map(account_from_row)
                .collect::<Result<Vec<_>, _>>()?;
                let agents = sql::query(
                    "SELECT a.id, a.name, x.account_id FROM agents a \
                     JOIN agent_profiles p ON p.org_id = a.org_id AND p.agent_id = a.id AND p.connected_by = $2 \
                     LEFT JOIN mcp_account_agents x ON x.org_id = a.org_id AND x.agent_id = a.id \
                          AND x.server_id = $1 \
                     ORDER BY a.name LIMIT 200",
                )
                .bind(server_id)
                .bind(me)
                .fetch_all(&mut *c)
                .await?
                .iter()
                .map(|r| {
                    Ok(McpAccountAgent {
                        agent_id: r.try_get("id")?,
                        name: r.try_get("name")?,
                        account_id: r.try_get("account_id")?,
                    })
                })
                .collect::<Result<Vec<_>, ApiError>>()?;
                Ok::<_, ApiError>(McpAccountList { items, agents })
            })
        })
        .await?;
    Ok(Json(list))
}

#[utoipa::path(
    patch,
    path = "/v1/mcp-servers/{server_id}/accounts/{account_id}",
    operation_id = "update_mcp_account",
    tag = "mcp",
    summary = "Rename an account of yours at an MCP server, or make it your default",
    params(
        ("server_id" = String, Path, description = "Server id"),
        ("account_id" = String, Path, description = "Account id"),
    ),
    request_body = McpAccountPatch,
    responses(
        (status = 200, description = "OK", body = McpAccount),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn update_account(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((server_id, account_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(input): ApiJson<McpAccountPatch>,
) -> Result<Json<McpAccount>, ApiError> {
    let me = signed_in_user(&org)?;
    let name = input.name.as_deref().map(account_name).transpose()?;
    if input.is_default == Some(false) {
        return Err(ApiError::validation(
            "make another account the default instead",
        ));
    }
    let account = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                own_account(c, me, server_id, account_id).await?;
                if let Some(name) = &name
                    && name_taken(c, me, server_id, name, Some(account_id)).await?
                {
                    return Err(name_conflict());
                }
                if input.is_default == Some(true) {
                    make_default(c, me, server_id, account_id).await?;
                }
                if let Some(name) = name {
                    sql::query("UPDATE mcp_server_accounts SET name = $2 WHERE id = $1")
                        .bind(account_id)
                        .bind(name)
                        .execute(&mut *c)
                        .await?;
                }
                own_account(c, me, server_id, account_id).await
            })
        })
        .await?;
    Ok(Json(account))
}

/// Two statements: the one-default index is checked row by row.
async fn make_default(
    c: &mut PgConnection,
    me: Uuid,
    server_id: Uuid,
    account_id: Uuid,
) -> Result<(), ApiError> {
    sql::query(
        "UPDATE mcp_server_accounts SET is_default = false \
         WHERE server_id = $1 AND user_id = $2 AND is_default AND id <> $3",
    )
    .bind(server_id)
    .bind(me)
    .bind(account_id)
    .execute(&mut *c)
    .await?;
    sql::query("UPDATE mcp_server_accounts SET is_default = true WHERE id = $1")
        .bind(account_id)
        .execute(&mut *c)
        .await?;
    Ok(())
}

#[utoipa::path(
    delete,
    path = "/v1/mcp-servers/{server_id}/accounts/{account_id}",
    operation_id = "delete_mcp_account",
    tag = "mcp",
    summary = "Disconnect an account of yours from an MCP server",
    params(
        ("server_id" = String, Path, description = "Server id"),
        ("account_id" = String, Path, description = "Account id"),
    ),
    responses(
        (status = 204, description = "Disconnected: no agent uses it from now on"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn delete_account(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((server_id, account_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let me = signed_in_user(&org)?;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let gone = own_account(c, me, server_id, account_id).await?;
                sql::query("DELETE FROM mcp_server_accounts WHERE id = $1")
                    .bind(account_id)
                    .execute(&mut *c)
                    .await?;
                if gone.is_default {
                    let next: Option<Uuid> = sql::query_scalar(
                        "SELECT id FROM mcp_server_accounts WHERE server_id = $1 AND user_id = $2 \
                         ORDER BY created_at, id LIMIT 1",
                    )
                    .bind(server_id)
                    .bind(me)
                    .fetch_optional(&mut *c)
                    .await?;
                    if let Some(next) = next {
                        make_default(c, me, server_id, next).await?;
                    }
                }
                let event = audit::mcp_server_changed(
                    kind::MCP_ACCOUNT_REMOVED,
                    org.actor(),
                    org.org_id,
                    server_id,
                );
                audit::append(c, org.org_id, &event).await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    put,
    path = "/v1/mcp-servers/{server_id}/agents/{agent_id}/account",
    operation_id = "set_mcp_agent_account",
    tag = "mcp",
    summary = "Pick which of your accounts one of your agents uses at an MCP server",
    params(
        ("server_id" = String, Path, description = "Server id"),
        ("agent_id" = String, Path, description = "An agent the caller connected"),
    ),
    request_body = McpAccountChoice,
    responses(
        (status = 204, description = "OK"),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn choose_account(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((server_id, agent_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(input): ApiJson<McpAccountChoice>,
) -> Result<StatusCode, ApiError> {
    let me = signed_in_user(&org)?;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                super::exists_or_404(
                    c,
                    sql::query_scalar(
                        "SELECT 1 FROM agent_profiles WHERE agent_id = $1 AND connected_by = $2",
                    )
                    .bind(agent_id)
                    .bind(me),
                )
                .await?;
                match input.account_id {
                    Some(account_id) => {
                        own_account(c, me, server_id, account_id).await?;
                        sql::query(
                            "INSERT INTO mcp_account_agents (org_id, agent_id, server_id, account_id) \
                             VALUES ($1, $2, $3, $4) \
                             ON CONFLICT (org_id, agent_id, server_id) \
                             DO UPDATE SET account_id = excluded.account_id",
                        )
                        .bind(org.org_id)
                        .bind(agent_id)
                        .bind(server_id)
                        .bind(account_id)
                        .execute(&mut *c)
                        .await?;
                    }
                    None => {
                        load_server(c, server_id, false).await?;
                        sql::query(
                            "DELETE FROM mcp_account_agents WHERE agent_id = $1 AND server_id = $2",
                        )
                        .bind(agent_id)
                        .bind(server_id)
                        .execute(&mut *c)
                        .await?;
                    }
                }
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------------------------
// A sign-in's end, and its server

/// A finished sign-in to a server being saved.
pub(super) struct Finished {
    pub credential_id: Uuid,
    pub client_id: Uuid,
}

/// The caller's own finished sign-in at `url`, not used yet.
pub(super) async fn finished(
    c: &mut PgConnection,
    me: Option<Uuid>,
    flow_id: Uuid,
    url: &str,
) -> Result<Finished, ApiError> {
    let row: Option<(Uuid, Uuid)> = sql::query_as(
        "SELECT f.credential_id, f.mcp_oauth_client_id FROM integration_oauth_flows f \
         JOIN integration_credentials t ON t.id = f.credential_id \
         WHERE f.id = $1 AND f.created_by = $2 AND f.provider = $3 AND f.mcp_url = $4 \
           AND f.status = 'done' AND f.mcp_server_id IS NULL AND f.mcp_oauth_client_id IS NOT NULL \
           AND f.finished_at > now() - make_interval(secs => $5) \
         FOR UPDATE OF f",
    )
    .bind(flow_id)
    .bind(me)
    .bind(PROVIDER)
    .bind(url)
    .bind(CLAIM_WINDOW_SECS)
    .fetch_optional(c)
    .await?;
    let (credential_id, client_id) = row.ok_or_else(|| {
        ApiError::validation(
            "`credential.flow_id` is not your finished sign-in to this address, or it is too old: sign in again",
        )
    })?;
    Ok(Finished {
        credential_id,
        client_id,
    })
}

/// Gives a finished sign-in to its server, just saved: its client becomes the server's, and it becomes the caller's
/// own account there. A caller who has one signed in to it again: their default account goes on with the new sign-in.
pub(super) async fn claim(
    c: &mut PgConnection,
    org: &OrgBinding,
    flow_id: Uuid,
    server_id: Uuid,
    url: &str,
) -> Result<(), ApiError> {
    let me = signed_in_user(org)?;
    let f = finished(c, Some(me), flow_id, url).await?;
    sql::query("UPDATE mcp_oauth_clients SET server_id = $2 WHERE id = $1")
        .bind(f.client_id)
        .bind(server_id)
        .execute(&mut *c)
        .await?;
    let default: Option<Uuid> = sql::query_scalar(
        "SELECT id FROM mcp_server_accounts WHERE server_id = $1 AND user_id = $2 AND is_default FOR UPDATE",
    )
    .bind(server_id)
    .bind(me)
    .fetch_optional(&mut *c)
    .await?;
    let account = match default {
        Some(account) => {
            renew_account(c, account, me, &f).await?;
            account
        }
        None => {
            room_for_one(c, me, server_id).await?;
            add_account(c, org.org_id, server_id, me, &f, None).await?
        }
    };
    sql::query(
        "UPDATE integration_oauth_flows SET mcp_server_id = $2, mcp_account_id = $3 WHERE id = $1",
    )
    .bind(flow_id)
    .bind(server_id)
    .bind(account)
    .execute(&mut *c)
    .await?;
    let event = audit::mcp_server_changed(
        kind::MCP_ACCOUNT_CONNECTED,
        org.actor(),
        org.org_id,
        server_id,
    );
    audit::append(c, org.org_id, &event).await?;
    Ok(())
}

/// Removes the server's clients made for another address than `url` (all of them without one), and with them every
/// account that signed in through them.
pub(super) async fn drop_clients(
    c: &mut PgConnection,
    server_id: Uuid,
    keep_url: Option<&str>,
) -> Result<(), ApiError> {
    sql::query("DELETE FROM mcp_oauth_clients WHERE server_id = $1 AND url IS DISTINCT FROM $2")
        .bind(server_id)
        .bind(keep_url)
        .execute(c)
        .await?;
    Ok(())
}

/// The user signed in to their account again.
async fn renew_account(
    c: &mut PgConnection,
    account_id: Uuid,
    user_id: Uuid,
    f: &Finished,
) -> Result<(), ApiError> {
    let updated = sql::query(
        "UPDATE mcp_server_accounts SET credential_id = $3, client_id = $4, status = 'connected', \
             refresh_lease_until = NULL, signed_in_at = now() WHERE id = $1 AND user_id = $2",
    )
    .bind(account_id)
    .bind(user_id)
    .bind(f.credential_id)
    .bind(f.client_id)
    .execute(c)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(ApiError::not_found());
    }
    Ok(())
}

async fn add_account(
    c: &mut PgConnection,
    org_id: Uuid,
    server_id: Uuid,
    user_id: Uuid,
    f: &Finished,
    name: Option<String>,
) -> Result<Uuid, ApiError> {
    // One sign-in of a user at a time, so two popups never pick one name or both become the default.
    sql::query("SELECT 1 FROM memberships WHERE org_id = $1 AND user_id = $2 FOR UPDATE")
        .bind(org_id)
        .bind(user_id)
        .execute(&mut *c)
        .await?;
    let names: Vec<String> = sql::query_scalar(
        "SELECT name FROM mcp_server_accounts WHERE server_id = $1 AND user_id = $2",
    )
    .bind(server_id)
    .bind(user_id)
    .fetch_all(&mut *c)
    .await?;
    let base = name.unwrap_or_else(|| "Account".to_owned());
    let name = free_name(&base, &names);
    Ok(sql::query_scalar(
        "INSERT INTO mcp_server_accounts (org_id, server_id, user_id, client_id, name, is_default, credential_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(org_id)
    .bind(server_id)
    .bind(user_id)
    .bind(f.client_id)
    .bind(name)
    .bind(names.is_empty())
    .bind(f.credential_id)
    .fetch_one(&mut *c)
    .await?)
}

/// `base`, or `base 2`, `base 3`... when it is taken.
fn free_name(base: &str, taken: &[String]) -> String {
    let mut name = base.to_owned();
    let mut n = 2;
    while taken.contains(&name) {
        let short: String = base.chars().take(55).collect();
        name = format!("{short} {n}");
        n += 1;
    }
    name
}

/// The gateway stored a sign-in's token set. For a saved server it becomes the user's account now; for one being
/// added it waits for [`claim`].
pub(super) async fn signed_in(
    c: &mut PgConnection,
    org_id: Uuid,
    flow_id: Uuid,
    credential_id: Uuid,
) -> Result<(), ApiError> {
    let row = sql::query(
        "SELECT mcp_url, mcp_server_id, mcp_account_id, mcp_account_name, mcp_oauth_client_id, created_by \
         FROM integration_oauth_flows WHERE id = $1",
    )
    .bind(flow_id)
    .fetch_one(&mut *c)
    .await?;
    let client_id: Uuid = row
        .try_get::<Option<Uuid>, _>("mcp_oauth_client_id")?
        .ok_or_else(|| ApiError::conflict("the sign-in has no client"))?;
    let Some(server_id) = row.try_get::<Option<Uuid>, _>("mcp_server_id")? else {
        return Ok(());
    };
    let user: Uuid = row
        .try_get::<Option<Uuid>, _>("created_by")?
        .ok_or_else(|| ApiError::bare(Kind::Internal))?;
    // Locked, so its address cannot change before the account is in.
    let server = load_server(c, server_id, true).await?;
    let url: String = row.try_get("mcp_url")?;
    if server.auth != ServerAuth::Oauth || server.url != url {
        return Err(ApiError::conflict("the server changed during the sign-in"));
    }
    let f = Finished {
        credential_id,
        client_id,
    };
    match row.try_get::<Option<Uuid>, _>("mcp_account_id")? {
        Some(account_id) => renew_account(c, account_id, user, &f).await?,
        None => {
            room_for_one(c, user, server_id).await?;
            let name = row.try_get("mcp_account_name")?;
            let account = add_account(c, org_id, server_id, user, &f, name).await?;
            sql::query("UPDATE integration_oauth_flows SET mcp_account_id = $2 WHERE id = $1")
                .bind(flow_id)
                .bind(account)
                .execute(&mut *c)
                .await?;
        }
    }
    let event = audit::mcp_server_changed(
        kind::MCP_ACCOUNT_CONNECTED,
        ls_audit::Actor::User(user),
        org_id,
        server_id,
    );
    audit::append(c, org_id, &event).await?;
    Ok(())
}

/// The authorization server no longer knows the flow's client: the next sign-in registers another.
pub(super) async fn forget_client(c: &mut PgConnection, flow_id: Uuid) -> Result<(), ApiError> {
    sql::query(
        "UPDATE mcp_oauth_clients SET expires_at = now() WHERE source <> 'manual' \
           AND id = (SELECT mcp_oauth_client_id FROM integration_oauth_flows WHERE id = $1)",
    )
    .bind(flow_id)
    .execute(c)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// The gateway's side

/// How a client proves itself at the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpTokenAuth {
    /// A public client: PKCE only.
    None,
    Basic,
    Post,
}

impl McpTokenAuth {
    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Basic => "basic",
            Self::Post => "post",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "basic" => Self::Basic,
            "post" => Self::Post,
            _ => Self::None,
        }
    }
}

/// Locksmith's client at a server's authorization server. Its secret by id only.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpOAuthClient {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub client_id: String,
    pub token_auth: McpTokenAuth,
    /// The sealed client secret (version 1 of this id); `null` for a public client.
    #[schema(required = true)]
    pub secret_credential_id: Option<Uuid>,
    #[schema(required = true)]
    pub scope: Option<String>,
    pub resource: String,
    pub iss_required: bool,
    pub redirect_uri: String,
    /// An admin registered it by hand, so the gateway never replaces it.
    pub manual: bool,
    /// The install's own app at the vendor: the gateway has its secret.
    pub install_app: bool,
}

/// What the gateway signs a user in to an MCP server with.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpFlow {
    pub url: String,
    /// The client to use; `null`: discover the authorization server and register one.
    #[schema(required = true)]
    pub client: Option<McpOAuthClient>,
    /// The client id an admin typed in, to use with what the gateway discovers.
    #[schema(required = true)]
    pub manual_client_id: Option<String>,
    /// The typed-in client has a secret.
    pub manual_client_confidential: bool,
}

macro_rules! client_columns {
    () => {
        "o.issuer, o.authorization_endpoint, o.token_endpoint, o.client_id AS oauth_client_id, o.token_auth, \
         o.secret_credential_id, o.scope, o.resource, o.iss_required, o.redirect_uri, o.source"
    };
}

fn client_from_row(r: &PgRow) -> Result<McpOAuthClient, ApiError> {
    let source: String = r.try_get("source")?;
    Ok(McpOAuthClient {
        issuer: r.try_get("issuer")?,
        authorization_endpoint: r.try_get("authorization_endpoint")?,
        token_endpoint: r.try_get("token_endpoint")?,
        client_id: r.try_get("oauth_client_id")?,
        token_auth: McpTokenAuth::parse(&r.try_get::<String, _>("token_auth")?),
        secret_credential_id: r.try_get("secret_credential_id")?,
        scope: r.try_get("scope")?,
        resource: r.try_get("resource")?,
        iss_required: r.try_get("iss_required")?,
        redirect_uri: r.try_get("redirect_uri")?,
        manual: source == "manual",
        install_app: source == "install_app",
    })
}

async fn client(c: &mut PgConnection, id: Uuid) -> Result<McpOAuthClient, ApiError> {
    let row = sql::query(concat!(
        "SELECT ",
        client_columns!(),
        " FROM mcp_oauth_clients o WHERE o.id = $1"
    ))
    .bind(id)
    .fetch_optional(c)
    .await?
    .ok_or_else(ApiError::not_found)?;
    client_from_row(&row)
}

/// What the gateway needs to know of an MCP sign-in; `None` for an integration's.
pub(super) async fn flow_view(
    c: &mut PgConnection,
    flow_id: Uuid,
) -> Result<Option<McpFlow>, ApiError> {
    let row = sql::query(
        "SELECT mcp_url, mcp_oauth_client_id, mcp_manual_client_id, \
             mcp_manual_credential_id IS NOT NULL AS has_secret \
         FROM integration_oauth_flows WHERE id = $1 AND provider = $2",
    )
    .bind(flow_id)
    .bind(PROVIDER)
    .fetch_optional(&mut *c)
    .await?;
    let Some(row) = row else { return Ok(None) };
    Ok(Some(McpFlow {
        url: row.try_get("mcp_url")?,
        client: match row.try_get::<Option<Uuid>, _>("mcp_oauth_client_id")? {
            Some(id) => Some(client(c, id).await?),
            None => None,
        },
        manual_client_id: row.try_get("mcp_manual_client_id")?,
        manual_client_confidential: row.try_get("has_secret")?,
    }))
}

/// How the gateway got a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpClientSource {
    /// Dynamic client registration (RFC 7591).
    Registered,
    /// The client id is the address of the gateway's own client metadata document.
    MetadataDocument,
    /// The one the admin typed in.
    Manual,
    /// The install's own app at the vendor, whose secret stays with the gateway.
    InstallApp,
}

/// The client the gateway will sign the user in with.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewMcpOAuthClient {
    pub source: McpClientSource,
    #[schema(max_length = 2048)]
    pub issuer: String,
    #[schema(max_length = 2048)]
    pub authorization_endpoint: String,
    #[schema(max_length = 2048)]
    pub token_endpoint: String,
    #[schema(max_length = 2048)]
    pub client_id: String,
    pub token_auth: McpTokenAuth,
    /// A registered client's secret, sealed to the workspace's key.
    #[serde(default)]
    pub secret: Option<SealedTokenSet>,
    /// When that secret ends (Unix seconds).
    #[serde(default)]
    pub secret_expires_at: Option<i64>,
    #[serde(default)]
    #[schema(max_length = 8192)]
    pub scope: Option<String>,
    #[schema(max_length = 2048)]
    pub resource: String,
    #[serde(default)]
    pub iss_required: bool,
    #[schema(max_length = 2048)]
    pub redirect_uri: String,
    /// For the install's own app: where its users choose what it may reach.
    #[serde(default)]
    #[schema(max_length = 2048)]
    pub install_url: Option<String>,
}

fn checked_client(n: &NewMcpOAuthClient) -> Result<(), ApiError> {
    let https = |s: &str| {
        s.len() <= 2048 && url::Url::parse(s).is_ok_and(|u| u.scheme() == "https" && u.has_host())
    };
    for (field, v) in [
        ("issuer", &n.issuer),
        ("authorization_endpoint", &n.authorization_endpoint),
        ("token_endpoint", &n.token_endpoint),
        ("resource", &n.resource),
    ] {
        if !https(v) {
            return Err(ApiError::validation(format!(
                "`{field}` is not an https URL"
            )));
        }
    }
    if let Some(u) = &n.install_url
        && (n.source != McpClientSource::InstallApp || !https(u))
    {
        return Err(ApiError::validation(
            "`install_url` is an https URL, for the install's own app only",
        ));
    }
    if n.client_id.is_empty() || n.client_id.len() > 2048 || n.client_id.contains('\0') {
        return Err(ApiError::validation("`client_id` is not a client id"));
    }
    if n.scope.as_ref().is_some_and(|s| s.len() > 8192) || n.redirect_uri.len() > 2048 {
        return Err(ApiError::validation(
            "`scope` or `redirect_uri` is too long",
        ));
    }
    Ok(())
}

#[utoipa::path(
    put,
    path = "/internal/v1/oauth-flows/{flow_id}/mcp-client",
    operation_id = "store_mcp_oauth_client",
    tag = "internal",
    summary = "Keep the client the gateway signs a user in to an MCP server with (gateway only)",
    params(
        ("flow_id" = Uuid, Path, description = "Flow id"),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    request_body = NewMcpOAuthClient,
    responses(
        (status = 204, description = "Stored: the flow uses it"),
        (status = 404, description = "No such MCP sign-in under way in this org"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn store_client(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(flow_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<NewMcpOAuthClient>,
) -> Result<StatusCode, ApiError> {
    checked_client(&input)?;
    let org_id = org.org_id;
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "SELECT mcp_url, mcp_server_id, mcp_manual_client_id, mcp_manual_credential_id, created_by \
                     FROM integration_oauth_flows WHERE id = $1 AND provider = $2 AND status = 'started' \
                       AND created_at > now() - make_interval(secs => $3) FOR UPDATE",
                )
                .bind(flow_id)
                .bind(PROVIDER)
                .bind(FLOW_WINDOW_SECS)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let created_by: Option<Uuid> = row.try_get("created_by")?;
                let (source, secret) = match input.source {
                    McpClientSource::Manual => {
                        let typed: Option<String> = row.try_get("mcp_manual_client_id")?;
                        if typed.as_deref() != Some(input.client_id.as_str())
                            || input.secret.is_some()
                        {
                            return Err(ApiError::validation(
                                "that is not the client the admin typed in",
                            ));
                        }
                        (
                            "manual",
                            row.try_get::<Option<Uuid>, _>("mcp_manual_credential_id")?,
                        )
                    }
                    McpClientSource::MetadataDocument if input.secret.is_none() => {
                        ("metadata_document", None)
                    }
                    McpClientSource::MetadataDocument => {
                        return Err(ApiError::validation(
                            "a client metadata document has no secret",
                        ));
                    }
                    McpClientSource::InstallApp if input.secret.is_none() => ("install_app", None),
                    McpClientSource::InstallApp => {
                        return Err(ApiError::validation(
                            "the install's own app keeps its secret in the gateway",
                        ));
                    }
                    McpClientSource::Registered => (
                        "registered",
                        match input.secret {
                            Some(t) => Some(
                                store_token_set(c, org_id, None, None, PROVIDER, created_by, t)
                                    .await?,
                            ),
                            None => None,
                        },
                    ),
                };
                let has_secret = secret.is_some() || source == "install_app";
                if (input.token_auth == McpTokenAuth::None) == has_secret {
                    return Err(ApiError::validation(
                        "a client has a secret exactly when it signs in with one",
                    ));
                }
                let id: Uuid = sql::query_scalar(
                    "INSERT INTO mcp_oauth_clients (org_id, server_id, url, issuer, authorization_endpoint, \
                         token_endpoint, client_id, secret_credential_id, token_auth, scope, resource, iss_required, \
                         source, redirect_uri, expires_at, created_by, install_url) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, \
                         to_timestamp($15::double precision), $16, $17) RETURNING id",
                )
                .bind(org_id)
                .bind(row.try_get::<Option<Uuid>, _>("mcp_server_id")?)
                .bind(row.try_get::<String, _>("mcp_url")?)
                .bind(&input.issuer)
                .bind(&input.authorization_endpoint)
                .bind(&input.token_endpoint)
                .bind(&input.client_id)
                .bind(secret)
                .bind(input.token_auth.as_str())
                .bind(&input.scope)
                .bind(&input.resource)
                .bind(input.iss_required)
                .bind(source)
                .bind(&input.redirect_uri)
                .bind(
                    input
                        .secret_expires_at
                        .filter(|s| (1..=4_102_444_800).contains(s))
                        .map(|s| s as f64),
                )
                .bind(created_by)
                .bind(&input.install_url)
                .fetch_one(&mut *c)
                .await?;
                sql::query(
                    "UPDATE integration_oauth_flows SET mcp_oauth_client_id = $2 WHERE id = $1",
                )
                .bind(flow_id)
                .bind(id)
                .execute(&mut *c)
                .await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    tracing::info!(flow_id = %flow_id, "mcp oauth client stored");
    Ok(StatusCode::NO_CONTENT)
}

/// The sign-in the gateway uses at a server: a sealed token set by id, and the client it was made with.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpAccountSignIn {
    /// The account, whose token set the gateway may refresh; `null` for a sign-in whose server is not saved yet.
    #[schema(required = true)]
    pub account_id: Option<Uuid>,
    /// The sealed token set (version 1 of this id).
    pub credential_id: Uuid,
    pub client: McpOAuthClient,
}

pub(super) async fn check_sign_in(
    c: &mut PgConnection,
    credential_id: Uuid,
    account_id: Option<Uuid>,
) -> Result<McpAccountSignIn, ApiError> {
    let client_id: Option<Uuid> = match account_id {
        Some(id) => {
            sql::query_scalar(
                "SELECT client_id FROM mcp_server_accounts WHERE id = $1 AND credential_id = $2",
            )
            .bind(id)
            .bind(credential_id)
            .fetch_optional(&mut *c)
            .await?
        }
        None => sql::query_scalar(
            "SELECT mcp_oauth_client_id FROM integration_oauth_flows WHERE credential_id = $1 AND provider = $2",
        )
        .bind(credential_id)
        .bind(PROVIDER)
        .fetch_optional(&mut *c)
        .await?
        .flatten(),
    };
    Ok(McpAccountSignIn {
        account_id,
        credential_id,
        client: client(c, client_id.ok_or_else(ApiError::not_found)?).await?,
    })
}

/// The account a check of a saved server signs in with: the default one of who asked, when it works.
pub(super) async fn check_account(
    c: &mut PgConnection,
    server_id: Uuid,
    user: Option<Uuid>,
) -> Result<Option<(Uuid, Uuid)>, ApiError> {
    Ok(sql::query_as(
        "SELECT id, credential_id FROM mcp_server_accounts \
         WHERE server_id = $1 AND user_id = $2 AND is_default AND status = 'connected'",
    )
    .bind(server_id)
    .bind(user)
    .fetch_optional(c)
    .await?)
}

/// Whether an agent has an account to use at a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpAgentAccountStatus {
    Connected,
    /// Its user has to sign in to the account again.
    NeedsSignIn,
    /// Its user has no account at the server.
    NotConnected,
    /// The agent belongs to no user, so it has no account.
    NoUser,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct McpAgentAccount {
    pub status: McpAgentAccountStatus,
    /// With `connected` only.
    #[schema(required = true)]
    pub account: Option<McpAccountSignIn>,
}

#[utoipa::path(
    get,
    path = "/internal/v1/gateway/mcp-servers/{server_id}/agents/{agent_id}/account",
    operation_id = "get_mcp_agent_account",
    tag = "internal",
    summary = "The account an agent uses at an MCP server: its user's (gateway only)",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
        ("server_id" = Uuid, Path, description = "Server id"),
        ("agent_id" = Uuid, Path, description = "Agent id"),
    ),
    responses(
        (status = 200, description = "OK", body = McpAgentAccount),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn agent_account(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath((server_id, agent_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Json<McpAgentAccount>, ApiError> {
    let source = state.project_access();
    let answer = state
        .db()
        .with_org(org.org_id, move |c| {
            Box::pin(async move {
                let none = |status| {
                    Ok::<_, ApiError>(McpAgentAccount {
                        status,
                        account: None,
                    })
                };
                if load_server(c, server_id, false).await?.auth != ServerAuth::Oauth {
                    return Err(ApiError::not_found());
                }
                let Some(user) = caller_of(c, &source, org.org_id, agent_id).await?.person else {
                    return none(McpAgentAccountStatus::NoUser);
                };
                // The account picked for the agent, else the user's default. A pick made by a user the agent no
                // longer belongs to never counts.
                let row = sql::query(concat!(
                    "SELECT a.id, a.status, a.credential_id, ",
                    client_columns!(),
                    " FROM mcp_server_accounts a \
                     JOIN mcp_oauth_clients o ON o.org_id = a.org_id AND o.id = a.client_id \
                     LEFT JOIN mcp_account_agents x ON x.org_id = a.org_id AND x.account_id = a.id \
                          AND x.agent_id = $3 \
                     WHERE a.server_id = $1 AND a.user_id = $2 AND (x.agent_id IS NOT NULL OR a.is_default) \
                     ORDER BY x.agent_id IS NULL LIMIT 1"
                ))
                .bind(server_id)
                .bind(user)
                .bind(agent_id)
                .fetch_optional(&mut *c)
                .await?;
                let Some(row) = row else {
                    return none(McpAgentAccountStatus::NotConnected);
                };
                if row.try_get::<String, _>("status")? != "connected" {
                    return none(McpAgentAccountStatus::NeedsSignIn);
                }
                Ok(McpAgentAccount {
                    status: McpAgentAccountStatus::Connected,
                    account: Some(McpAccountSignIn {
                        account_id: Some(row.try_get("id")?),
                        credential_id: row.try_get("credential_id")?,
                        client: client_from_row(&row)?,
                    }),
                })
            })
        })
        .await?;
    Ok(Json(answer))
}

/// The account's token set and user, the row locked, or `404`.
async fn locked(c: &mut PgConnection, account_id: Uuid) -> Result<(Uuid, Uuid), ApiError> {
    sql::query_as("SELECT credential_id, user_id FROM mcp_server_accounts WHERE id = $1 FOR UPDATE")
        .bind(account_id)
        .fetch_optional(c)
        .await?
        .ok_or_else(ApiError::not_found)
}

#[utoipa::path(
    post,
    path = "/internal/v1/mcp-accounts/{account_id}/oauth-refresh",
    operation_id = "lease_mcp_account_refresh",
    tag = "internal",
    summary = "Ask to refresh an MCP account's access token (gateway only)",
    params(
        ("account_id" = Uuid, Path, description = "Account id"),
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
    ApiPath(account_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<RefreshAsk>,
) -> Result<Json<RefreshLease>, ApiError> {
    let org_id = org.org_id;
    let lease = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let (current, _) = locked(c, account_id).await?;
                let answer = |status: &str| RefreshLease {
                    status: status.to_owned(),
                    credential_ref: None,
                    environment_id: None,
                };
                if credential_id(&input.credential_ref) != Some(current) {
                    return Ok::<_, ApiError>(RefreshLease {
                        credential_ref: Some(crate::public_id::to_ref(current)),
                        ..answer("replaced")
                    });
                }
                if input.release {
                    sql::query(
                        "UPDATE mcp_server_accounts SET refresh_lease_until = NULL WHERE id = $1",
                    )
                    .bind(account_id)
                    .execute(&mut *c)
                    .await?;
                    return Ok(answer("released"));
                }
                let granted = sql::query(
                    "UPDATE mcp_server_accounts SET refresh_lease_until = now() + make_interval(secs => $2) \
                     WHERE id = $1 AND (refresh_lease_until IS NULL OR refresh_lease_until < now())",
                )
                .bind(account_id)
                .bind(REFRESH_LEASE_SECS)
                .execute(&mut *c)
                .await?
                .rows_affected()
                    == 1;
                Ok(if granted {
                    RefreshLease {
                        environment_id: Some(org_id),
                        ..answer("granted")
                    }
                } else {
                    answer("busy")
                })
            })
        })
        .await?;
    Ok(Json(lease))
}

#[utoipa::path(
    put,
    path = "/internal/v1/mcp-accounts/{account_id}/oauth-credential",
    operation_id = "store_refreshed_mcp_account",
    tag = "internal",
    summary = "Store an MCP account's refreshed token set (gateway only)",
    params(
        ("account_id" = Uuid, Path, description = "Account id"),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    request_body = RefreshedTokenSet,
    responses(
        (status = 204, description = "The account signs in with it from now on"),
        (status = 409, description = "The account no longer signs in with `replaces`"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn store_refreshed(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(account_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<RefreshedTokenSet>,
) -> Result<StatusCode, ApiError> {
    let org_id = org.org_id;
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let (current, user) = locked(c, account_id).await?;
                if credential_id(&input.replaces) != Some(current) {
                    return Err(ApiError::conflict(
                        "the account signs in with another token set now",
                    ));
                }
                let new =
                    store_token_set(c, org_id, None, None, PROVIDER, Some(user), input.token_set)
                        .await?;
                // The trigger of migration 0157 deletes the token set it replaces.
                sql::query(
                    "UPDATE mcp_server_accounts SET credential_id = $2, status = 'connected', \
                         refresh_lease_until = NULL WHERE id = $1",
                )
                .bind(account_id)
                .bind(new)
                .execute(&mut *c)
                .await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    tracing::info!(account_id = %account_id, "mcp account token set refreshed");
    Ok(StatusCode::NO_CONTENT)
}

/// The token set the server or its authorization server refused.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpSignInEnded {
    pub credential_ref: String,
    /// The authorization server no longer knows the client either: the next sign-in registers another.
    #[serde(default)]
    pub client_refused: bool,
}

#[utoipa::path(
    post,
    path = "/internal/v1/mcp-accounts/{account_id}/sign-in-ended",
    operation_id = "end_mcp_account_sign_in",
    tag = "internal",
    summary = "An MCP account's sign-in no longer works: its user has to sign in again (gateway only)",
    params(
        ("account_id" = Uuid, Path, description = "Account id"),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    request_body = McpSignInEnded,
    responses(
        (status = 204, description = "Noted, or the account signs in with another token set by now"),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn sign_in_ended(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(account_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<McpSignInEnded>,
) -> Result<StatusCode, ApiError> {
    let org_id = org.org_id;
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let (current, user) = locked(c, account_id).await?;
                if credential_id(&input.credential_ref) == Some(current) {
                    sql::query(
                        "UPDATE mcp_server_accounts SET status = 'needs_sign_in', refresh_lease_until = NULL \
                         WHERE id = $1",
                    )
                    .bind(account_id)
                    .execute(&mut *c)
                    .await?;
                    if input.client_refused {
                        sql::query(
                            "UPDATE mcp_oauth_clients SET expires_at = now() WHERE source <> 'manual' \
                               AND id = (SELECT client_id FROM mcp_server_accounts WHERE id = $1)",
                        )
                        .bind(account_id)
                        .execute(&mut *c)
                        .await?;
                    }
                    live::note_user(org_id, user, Topic::Connect);
                }
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    tracing::info!(account_id = %account_id, "mcp account needs a new sign-in");
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_taken_name_gets_a_number() {
        let taken = ["Work".to_owned(), "Work 2".to_owned()];
        assert_eq!(free_name("Work", &taken), "Work 3");
        assert_eq!(free_name("Home", &taken), "Home");
        let long = "x".repeat(60);
        let next = free_name(&long, std::slice::from_ref(&long));
        assert!(next.chars().count() <= 60 && next.ends_with(" 2"));
    }
}
