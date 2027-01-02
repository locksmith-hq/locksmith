//! A user's accounts at MCP servers.

use super::*;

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

pub(super) fn account_from_row(r: &PgRow) -> Result<McpAccount, ApiError> {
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

pub(super) fn name_conflict() -> ApiError {
    ApiError::conflict("you have an account with that name at this server")
}

pub(super) async fn name_taken(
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

pub(super) async fn room_for_one(
    c: &mut PgConnection,
    me: Uuid,
    server_id: Uuid,
) -> Result<(), ApiError> {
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
pub(super) async fn own_account(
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
pub(crate) async fn mark_mine(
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
                super::super::exists_or_404(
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
