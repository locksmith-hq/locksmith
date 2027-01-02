//! Connecting a server.

use super::*;

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewMcpServer {
    #[schema(pattern = "^[a-z0-9][a-z0-9-]{0,31}$")]
    pub slug: String,
    pub display_name: String,
    /// A catalog entry: its URL and credential shape are used. Leave out for a custom server.
    pub catalog_key: Option<String>,
    /// Required for a custom server: an https URL with no credentials, query or fragment.
    pub url: Option<String>,
    pub credential: ServerCredential,
    /// Defaults to `true`.
    pub enabled: Option<bool>,
    /// Defaults to `read`.
    pub project_grant_max: Option<GrantMax>,
    /// Defaults to hiding every tool until someone opens it. `approve` is part of the Enterprise plan.
    pub default_access: Option<Defaults>,
    /// A custom server's logo: a base64 PNG, JPEG or WebP data URL of at most 64 KB. Not for a catalog server.
    pub icon: Option<String>,
}

/// Owners and admins connect a server. A slug or a secret already used is a `409`.
#[utoipa::path(
    post,
    path = "/v1/mcp-servers",
    operation_id = "create_mcp_server",
    tag = "mcp",
    summary = "Connect an MCP server",
    request_body = NewMcpServer,
    responses(
        (status = 201, description = "Created", body = McpServer),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewMcpServer>,
) -> Result<Response, ApiError> {
    org.require(Permission::McpServers)?;
    spec::name(&input.slug).map_err(|_| {
        ApiError::validation(
            "`slug` must be 1 to 32 lowercase letters, digits or hyphens, not starting with a hyphen",
        )
    })?;
    display_name(&input.display_name)?;
    super::super::validate_visible("display_name", &input.display_name)?;
    if let Some(icon) = &input.icon {
        if input.catalog_key.is_some() {
            return Err(ApiError::validation(
                "a catalog server's logo comes with the catalog: leave `icon` out",
            ));
        }
        server_icon(icon)?;
    }
    let entry = match &input.catalog_key {
        Some(key) => Some(
            mcp_catalog::find(key)
                .ok_or_else(|| ApiError::validation("`catalog_key` is not in the catalog"))?,
        ),
        None => None,
    };
    let url = match (&entry, input.url) {
        (Some(e), None) => e.url.to_owned(),
        (Some(_), Some(_)) => {
            return Err(ApiError::validation(
                "a catalog server takes its URL from the catalog: leave `url` out",
            ));
        }
        (None, Some(url)) => url,
        (None, None) => return Err(ApiError::validation("`url` is required")),
    };
    server_url(&url)?;
    let cred = credential(input.credential, entry)?;
    if entry.is_some_and(|e| e.oauth_only) && cred.auth != ServerAuth::Oauth {
        return Err(ApiError::validation(
            "that server signs its users in with OAuth only: send `auth: oauth`",
        ));
    }
    let source = if entry.is_some() { "catalog" } else { "custom" };
    let max = input.project_grant_max.unwrap_or(GrantMax::Read);
    let defaults = default_columns(&input.default_access.unwrap_or_default());
    let wants_approve = input
        .default_access
        .as_ref()
        .is_some_and(defaults_use_approve);
    // Connect means verified (CV-1): the gateway reaches the server and lists its tools before it is saved.
    let checker = state.mcp_check().cloned().ok_or_else(|| {
        ApiError::new(
            Kind::Unavailable,
            "connecting an MCP server needs the gateway, and none is set up (LOCKSMITH_GATEWAY_URL)",
        )
    })?;
    let check_id = state
        .db()
        .with_org(org, {
            let url = url.clone();
            let slug = input.slug.clone();
            let header = cred.header.clone();
            let template = cred.template.clone();
            let (auth, secret_id, version) = (cred.auth, cred.secret_id, cred.secret_version);
            let flow_id = cred.flow_id;
            move |c| {
                Box::pin(async move {
                    if let Some(secret_id) = secret_id {
                        require_free_secret(c, secret_id, None).await?;
                    }
                    let sign_in = match flow_id {
                        Some(f) => Some(mcp_oauth::finished(c, org.user, f, &url).await?),
                        None => None,
                    };
                    if wants_approve && !approvals_on(c, org.org_id).await? {
                        return Err(plan_approvals());
                    }
                    crate::plans::room(c, org.org_id, crate::plans::Counted::McpServers).await?;
                    let count: i64 = sql::query_scalar("SELECT count(*) FROM mcp_servers")
                        .fetch_one(&mut *c)
                        .await?;
                    if count >= MAX_SERVERS {
                        return Err(ApiError::conflict(format!(
                            "an org connects at most {MAX_SERVERS} MCP servers"
                        )));
                    }
                    let taken: Option<i32> =
                        sql::query_scalar("SELECT 1 FROM mcp_servers WHERE slug = $1")
                            .bind(&slug)
                            .fetch_optional(&mut *c)
                            .await?;
                    if taken.is_some() {
                        return Err(ApiError::conflict("an MCP server with that slug exists"));
                    }
                    let id: Uuid = sql::query_scalar(
                        "INSERT INTO mcp_server_checks (org_id, url, auth, secret_id, secret_version, header, \
                         template, created_by, oauth_credential_id, oauth_account_id) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id",
                    )
                    .bind(org.org_id)
                    .bind(url)
                    .bind(auth.as_str())
                    .bind(secret_id)
                    .bind(version)
                    .bind(header)
                    .bind(template)
                    .bind(org.user)
                    .bind(sign_in.map(|s| s.credential_id))
                    .bind(None::<Uuid>)
                    .fetch_one(&mut *c)
                    .await?;
                    Ok(id)
                })
            }
        })
        .await?;
    let outcome = checker.run(org.org_id, check_id).await.map_err(|e| {
        tracing::warn!(check_id = %check_id, reason = e.reason(), "mcp server check failed");
        ApiError::new(
            Kind::Unavailable,
            "Locksmith did not answer, so the server could not be checked: try again",
        )
    });
    let tools = match outcome {
        Ok(mcp_check::Outcome::Tools(tools)) => tools,
        Ok(mcp_check::Outcome::Failed(reason)) => {
            note_check(
                &state,
                &org,
                check_id,
                cred.secret_id,
                &outcome_slug(&reason),
            )
            .await?;
            return Err(ApiError::unprocessable(check_failed(&reason)));
        }
        Err(e) => {
            note_check(
                &state,
                &org,
                check_id,
                cred.secret_id,
                "gateway_unavailable",
            )
            .await?;
            return Err(e);
        }
    };
    let seen = seen_tools(tools);
    let server = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                if let Some(secret_id) = cred.secret_id {
                    require_free_secret(c, secret_id, None).await?;
                }
                crate::plans::room(c, org.org_id, crate::plans::Counted::McpServers).await?;
                let count: i64 = sql::query_scalar("SELECT count(*) FROM mcp_servers")
                    .fetch_one(&mut *c)
                    .await?;
                if count >= MAX_SERVERS {
                    return Err(ApiError::conflict(format!(
                        "an org connects at most {MAX_SERVERS} MCP servers"
                    )));
                }
                sql::query("UPDATE mcp_server_checks SET outcome = 'ok' WHERE id = $1")
                    .bind(check_id)
                    .execute(&mut *c)
                    .await?;
                let row = sql::query(concat!(
                    "INSERT INTO mcp_servers (org_id, slug, display_name, source, catalog_key, url, auth, \
                     secret_id, secret_version, header, template, enabled, project_grant_max, icon, created_by, \
                     check_outcome, checked_at, default_user_read, default_user_write, default_user_destructive, \
                     default_agent_identity_read, default_agent_identity_write, default_agent_identity_destructive) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, 'ok', now(), \
                     $16, $17, $18, $19, $20, $21) \
                     ON CONFLICT DO NOTHING RETURNING ",
                    server_columns!()
                ))
                .bind(org.org_id)
                .bind(&input.slug)
                .bind(input.display_name.trim())
                .bind(source)
                .bind(input.catalog_key)
                .bind(&url)
                .bind(cred.auth.as_str())
                .bind(cred.secret_id)
                .bind(cred.secret_version)
                .bind(cred.header)
                .bind(cred.template)
                .bind(input.enabled.unwrap_or(true))
                .bind(max.as_str())
                .bind(input.icon)
                .bind(org.user)
                .bind(defaults[0])
                .bind(defaults[1])
                .bind(defaults[2])
                .bind(defaults[3])
                .bind(defaults[4])
                .bind(defaults[5])
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(|| ApiError::conflict("an MCP server with that slug exists"))?;
                let mut server = server_from_row(&row)?;
                if let Some(flow_id) = cred.flow_id {
                    mcp_oauth::claim(c, &org, flow_id, server.id, &url).await?;
                    mcp_oauth::mark_mine(c, &org, std::slice::from_mut(&mut server)).await?;
                }
                record_tools(c, org.org_id, server.id, seen).await?;
                let event = audit::mcp_server_checked(
                    org.actor(),
                    org.org_id,
                    server.secret_id,
                    Some(server.id),
                    None,
                );
                audit::append(c, org.org_id, &event).await?;
                record_server(c, kind::MCP_SERVER_ADDED, &org, server.id).await?;
                Ok(server)
            })
        })
        .await?;
    Ok((StatusCode::CREATED, Json(server)).into_response())
}
