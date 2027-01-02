//! The OAuth client of a server, and refreshing its tokens.

use super::*;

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

pub(super) async fn client(c: &mut PgConnection, id: Uuid) -> Result<McpOAuthClient, ApiError> {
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
pub(crate) async fn flow_view(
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
                                store_token_set(c, org_id, None, PROVIDER, created_by, t)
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

pub(crate) async fn check_sign_in(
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
pub(crate) async fn check_account(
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
pub(super) async fn locked(
    c: &mut PgConnection,
    account_id: Uuid,
) -> Result<(Uuid, Uuid), ApiError> {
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
                    store_token_set(c, org_id, None, PROVIDER, Some(user), input.token_set).await?;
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
