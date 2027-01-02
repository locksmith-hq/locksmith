//! Starting a sign-in to an MCP server.

use super::*;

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
pub(super) enum Ask {
    New {
        url: String,
        client: Option<McpManualClient>,
    },
    Account {
        server_id: Uuid,
        input: NewMcpAccountSignIn,
    },
}

pub(super) fn signed_in_user(org: &OrgBinding) -> Result<Uuid, ApiError> {
    org.user.ok_or_else(|| {
        ApiError::validation("an account at an MCP server belongs to a user: sign in as one")
    })
}

pub(super) fn account_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 60 {
        return Err(ApiError::validation("`name` must be 1 to 60 characters"));
    }
    super::super::validate_visible("name", name)?;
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
