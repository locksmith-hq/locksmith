//! Changing and disconnecting a server.

use super::*;

/// Fields to change. The URL and the credential are for owners and admins; a steward may change `enabled`.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpServerPatch {
    pub display_name: Option<String>,
    pub url: Option<String>,
    pub credential: Option<ServerCredential>,
    pub enabled: Option<bool>,
    pub project_grant_max: Option<GrantMax>,
    /// Owners, admins and the server's stewards change it. Exceptions keep their answer.
    pub default_access: Option<Defaults>,
    /// Owners, admins and the server's stewards change it.
    pub user_input: Option<UserInput>,
    /// Owners and admins change it.
    pub when_tool_changes: Option<McpChangePolicyBody>,
}

#[utoipa::path(
    patch,
    path = "/v1/mcp-servers/{server_id}",
    operation_id = "update_mcp_server",
    tag = "mcp",
    summary = "Change an MCP server",
    params(("server_id" = String, Path, description = "Server id")),
    request_body = McpServerPatch,
    responses(
        (status = 200, description = "OK", body = McpServer),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn update(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<McpServerPatch>,
) -> Result<Json<McpServer>, ApiError> {
    if let Some(name) = &input.display_name {
        display_name(name)?;
    }
    let new_input = input.user_input.clone().map(user_input).transpose()?;
    // A new address or credential is saved only after the gateway reached the server with it (CV-1), as on Connect.
    let checked = if input.url.is_some() || input.credential.is_some() {
        Some(
            check_patch(
                &state,
                org,
                server_id,
                input.url.clone(),
                input.credential.clone(),
            )
            .await?,
        )
    } else {
        None
    };
    let access = state.access(org);
    let server = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let current = load_server(c, server_id, true).await?;
                let power = power(c, &org, current.steward_group_id).await?;
                let admin_only = input.url.is_some()
                    || input.credential.is_some()
                    || input.display_name.is_some()
                    || input.project_grant_max.is_some()
                    || input.when_tool_changes.is_some();
                let allowed = match power {
                    Power::Admin => true,
                    Power::Steward => !admin_only,
                    Power::Member => false,
                };
                if !allowed {
                    let lacks = if admin_only {
                        Permission::McpServers
                    } else {
                        Permission::McpRules
                    };
                    return Err(org.refused(lacks, ApiError::forbidden()));
                }
                super::super::validate_rename(
                    &current.display_name,
                    input.display_name.as_deref().map(str::trim),
                    |n| super::super::validate_visible("display_name", n),
                )?;
                if let Some(new) = &input.default_access
                    && rules_by_permission_only(c, &org, current.steward_group_id).await?
                {
                    for (kind, new, now) in [
                        (
                            SubjectKind::UserAgents,
                            new.user_agents,
                            current.default_access.user_agents,
                        ),
                        (
                            SubjectKind::AgentIdentities,
                            new.agent_identities,
                            current.default_access.agent_identities,
                        ),
                    ] {
                        if new.opens_more_than(now)
                            && reaches_caller(c, &access, &org, kind, None).await?
                        {
                            return Err(not_for_yourself());
                        }
                    }
                }
                if input.default_access.as_ref().is_some_and(defaults_use_approve)
                    && !approvals_on(c, org.org_id).await?
                {
                    return Err(plan_approvals());
                }
                if let Some(url) = &input.url {
                    if current.catalog_key.is_some() {
                        return Err(ApiError::validation(
                            "a catalog server takes its URL from the catalog",
                        ));
                    }
                    server_url(url)?;
                }
                let entry = current.catalog_key.as_deref().and_then(mcp_catalog::find);
                let cred = match input.credential {
                    Some(cr) => Some(credential(cr, entry)?),
                    None => None,
                };
                if let Some(secret_id) = cred.as_ref().and_then(|c| c.secret_id) {
                    require_free_secret(c, secret_id, Some(server_id)).await?;
                }
                let changes = match input.when_tool_changes {
                    Some(body) => Some(
                        body.resolve(c, org.org_id, &current.when_tool_changes)
                            .await?,
                    ),
                    None => None,
                };
                if let Some(new) = &changes
                    && new.exceptions != current.when_tool_changes.exceptions
                {
                    save_change_exceptions(c, org.org_id, server_id, &new.exceptions).await?;
                }
                let new_defaults = input.default_access.as_ref().map(default_columns);
                let flow_id = cred.as_ref().and_then(|c| c.flow_id);
                // A new credential ends the bridge from an old binding: from now on the server's rules decide.
                let row = sql::query(concat!(
                    "UPDATE mcp_servers SET \
                     display_name = coalesce($2, display_name), \
                     url = coalesce($3, url), \
                     enabled = coalesce($4, enabled), \
                     project_grant_max = coalesce($5, project_grant_max), \
                     auth = CASE WHEN $6 THEN $7 ELSE auth END, \
                     secret_id = CASE WHEN $6 THEN $8 ELSE secret_id END, \
                     secret_version = CASE WHEN $6 THEN $9 ELSE secret_version END, \
                     header = CASE WHEN $6 THEN $10 ELSE header END, \
                     template = CASE WHEN $6 THEN $11 ELSE template END, \
                     require_secret_grant = CASE WHEN $6 THEN false ELSE require_secret_grant END, \
                     check_outcome = CASE WHEN $6 OR $3 IS NOT NULL THEN 'ok' ELSE check_outcome END, \
                     checked_at = CASE WHEN $6 OR $3 IS NOT NULL THEN now() ELSE checked_at END, \
                     default_user_read = coalesce($12, default_user_read), \
                     default_user_write = coalesce($13, default_user_write), \
                     default_user_destructive = coalesce($14, default_user_destructive), \
                     default_agent_identity_read = coalesce($15, default_agent_identity_read), \
                     default_agent_identity_write = coalesce($16, default_agent_identity_write), \
                     default_agent_identity_destructive = coalesce($17, default_agent_identity_destructive), \
                     input_forms = coalesce($18, input_forms), \
                     input_links = coalesce($19, input_links), \
                     input_link_domains = coalesce($20, input_link_domains), \
                     dynamic_skills = coalesce($21, dynamic_skills), \
                     on_description_change = coalesce($22, on_description_change), \
                     on_schema_change = coalesce($23, on_schema_change), \
                     on_hints_change = coalesce($24, on_hints_change), \
                     updated_at = now() \
                     WHERE id = $1 RETURNING ",
                    server_columns!()
                ))
                .bind(server_id)
                .bind(input.display_name.as_deref().map(str::trim))
                .bind(input.url)
                .bind(input.enabled)
                .bind(input.project_grant_max.map(GrantMax::as_str))
                .bind(cred.is_some())
                .bind(cred.as_ref().map(|c| c.auth.as_str()))
                .bind(cred.as_ref().and_then(|c| c.secret_id))
                .bind(cred.as_ref().and_then(|c| c.secret_version))
                .bind(cred.as_ref().and_then(|c| c.header.clone()))
                .bind(cred.as_ref().and_then(|c| c.template.clone()))
                .bind(new_defaults.map(|d| d[0]))
                .bind(new_defaults.map(|d| d[1]))
                .bind(new_defaults.map(|d| d[2]))
                .bind(new_defaults.map(|d| d[3]))
                .bind(new_defaults.map(|d| d[4]))
                .bind(new_defaults.map(|d| d[5]))
                .bind(new_input.as_ref().map(|i| i.forms))
                .bind(new_input.as_ref().map(|i| i.links))
                .bind(new_input.as_ref().map(|i| i.link_domains.clone()))
                .bind(new_input.as_ref().map(|i| i.dynamic_skills))
                .bind(changes.as_ref().map(|p| p.description.as_str()))
                .bind(changes.as_ref().map(|p| p.schema.as_str()))
                .bind(changes.as_ref().map(|p| p.hints.as_str()))
                .fetch_one(&mut *c)
                .await?;
                if let Some((check_id, secret_id, seen)) = checked {
                    sql::query("UPDATE mcp_server_checks SET outcome = 'ok' WHERE id = $1")
                        .bind(check_id)
                        .execute(&mut *c)
                        .await?;
                    record_tools(c, org.org_id, server_id, seen).await?;
                    let event = audit::mcp_server_checked(
                        org.actor(),
                        org.org_id,
                        secret_id,
                        Some(server_id),
                        None,
                    );
                    audit::append(c, org.org_id, &event).await?;
                }
                record_server(c, kind::MCP_SERVER_CHANGED, &org, server_id).await?;
                let mut server = server_from_row(&row)?;
                if let Some(flow_id) = flow_id {
                    mcp_oauth::claim(c, &org, flow_id, server_id, &server.url).await?;
                }
                // Accounts work only at the address their users signed in to, and only while the server uses them.
                if current.auth == ServerAuth::Oauth {
                    let keep = (server.auth == ServerAuth::Oauth).then_some(server.url.as_str());
                    mcp_oauth::drop_clients(c, server_id, keep).await?;
                }
                mcp_oauth::mark_mine(c, &org, std::slice::from_mut(&mut server)).await?;
                // A new address or credential that worked ends a disconnect.
                audit::mcp_server_link_changed(
                    c,
                    org.actor(),
                    org.org_id,
                    server_id,
                    current.disconnected_at,
                    server.disconnected_at,
                )
                .await?;
                Ok(server)
            })
        })
        .await?;
    Ok(Json(server))
}

/// Has the gateway try a saved server with a new address or credential before the change is saved. Only owners
/// and admins change those. Returns the check, the credential's secret and the tools the server listed; a check
/// that failed is a `422` and a gateway that did not answer a `503`, and nothing changes.
async fn check_patch(
    state: &AppState,
    org: OrgBinding,
    server_id: Uuid,
    url: Option<String>,
    credential_in: Option<ServerCredential>,
) -> Result<(Uuid, Option<Uuid>, Vec<SeenTool>), ApiError> {
    let checker = state.mcp_check().cloned().ok_or_else(|| {
        ApiError::new(
            Kind::Unavailable,
            "changing an MCP server's address or credential needs the gateway, and none is set up \
             (LOCKSMITH_GATEWAY_URL)",
        )
    })?;
    let (check_id, secret_id) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let current = load_server(c, server_id, false).await?;
                if power(c, &org, current.steward_group_id).await? != Power::Admin {
                    return Err(org.refused(Permission::McpServers, ApiError::forbidden()));
                }
                if let Some(url) = &url {
                    if current.catalog_key.is_some() {
                        return Err(ApiError::validation(
                            "a catalog server takes its URL from the catalog",
                        ));
                    }
                    server_url(url)?;
                }
                let entry = current.catalog_key.as_deref().and_then(mcp_catalog::find);
                let cred = match credential_in {
                    Some(cr) => credential(cr, entry)?,
                    None if current.auth == ServerAuth::Oauth => {
                        return Err(ApiError::validation(
                            "sign in at the new address first: send it with a `credential` of `auth: oauth`",
                        ));
                    }
                    None => Credential {
                        auth: current.auth,
                        flow_id: None,
                        secret_id: current.secret_id,
                        secret_version: current.secret_version,
                        header: current.header.clone(),
                        template: current.template.clone(),
                    },
                };
                if let Some(secret_id) = cred.secret_id {
                    require_free_secret(c, secret_id, Some(server_id)).await?;
                } else if cred.auth == ServerAuth::SecretHeader {
                    return Err(ApiError::validation(
                        "the server's secret was deleted: send a `credential` with another",
                    ));
                }
                let url = url.unwrap_or(current.url);
                let sign_in = match cred.flow_id {
                    Some(f) => Some(mcp_oauth::finished(c, org.user, f, &url).await?),
                    None => None,
                };
                let id: Uuid = sql::query_scalar(
                    "INSERT INTO mcp_server_checks (org_id, url, auth, secret_id, secret_version, header, \
                     template, created_by, oauth_credential_id, oauth_account_id) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id",
                )
                .bind(org.org_id)
                .bind(url)
                .bind(cred.auth.as_str())
                .bind(cred.secret_id)
                .bind(cred.secret_version)
                .bind(cred.header)
                .bind(cred.template)
                .bind(org.user)
                .bind(sign_in.map(|s| s.credential_id))
                .bind(None::<Uuid>)
                .fetch_one(&mut *c)
                .await?;
                Ok((id, cred.secret_id))
            })
        })
        .await?;
    match checker.run(org.org_id, check_id).await {
        Ok(mcp_check::Outcome::Tools(tools)) => Ok((check_id, secret_id, seen_tools(tools))),
        Ok(mcp_check::Outcome::Failed(reason)) => {
            note_check(state, &org, check_id, secret_id, &outcome_slug(&reason)).await?;
            Err(ApiError::unprocessable(check_failed(&reason)))
        }
        Err(e) => {
            tracing::warn!(check_id = %check_id, reason = e.reason(), "mcp server check failed");
            note_check(state, &org, check_id, secret_id, "gateway_unavailable").await?;
            Err(ApiError::new(
                Kind::Unavailable,
                "Locksmith did not answer, so the server could not be checked: try again",
            ))
        }
    }
}

/// Owners and admins remove a server; its tools and rules go with it. The row is kept in `deleted_rows` until
/// the purge.
#[utoipa::path(
    delete,
    path = "/v1/mcp-servers/{server_id}",
    operation_id = "delete_mcp_server",
    tag = "mcp",
    summary = "Remove an MCP server",
    params(("server_id" = String, Path, description = "Server id")),
    responses(
        (status = 204, description = "Removed"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn delete(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    org.require(Permission::McpServers)?;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let gone: Option<Uuid> =
                    sql::query_scalar("DELETE FROM mcp_servers WHERE id = $1 RETURNING id")
                        .bind(server_id)
                        .fetch_optional(&mut *c)
                        .await?;
                gone.ok_or_else(ApiError::not_found)?;
                record_server(c, kind::MCP_SERVER_REMOVED, &org, server_id).await?;
                Ok::<_, ApiError>(StatusCode::NO_CONTENT)
            })
        })
        .await
}
