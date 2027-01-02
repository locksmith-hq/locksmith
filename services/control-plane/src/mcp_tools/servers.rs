//! Tools for MCP servers and invites.

use super::*;

fn server_result(v: &Value) -> Value {
    json!({"server_id": str_field(v, "id"), "slug": str_field(v, "slug"),
           "name": str_field(v, "display_name"), "url": str_field(v, "url"),
           "enabled": str_field(v, "enabled"), "status": str_field(v, "status")})
}

pub(super) async fn list_mcp_servers(
    state: &AppState,
    principal: &McpPrincipal,
) -> Result<Value, ApiError> {
    let org = org_of(state, principal).await?;
    let Json(list) = mcp_servers::list(State(state.clone()), org).await?;
    let items = list
        .items
        .iter()
        .map(|s| serde_json::to_value(s).map(|v| server_result(&v)))
        .collect::<Result<_, _>>()
        .map_err(|_| ApiError::bare(Kind::Internal))?;
    Ok(page(items, None))
}

/// Connect an MCP server as the person. Its tools stay hidden from every agent (the API's default) until a user opens
/// them.
pub(super) async fn create_mcp_server(
    state: &AppState,
    principal: &McpPrincipal,
    a: NewServerArgs,
) -> Result<Value, ApiError> {
    let org = org_of(state, principal).await?;
    let auth = match (a.secret_id, a.project_id, a.environment_id) {
        (Some(secret), Some(project), Some(environment)) => {
            may_hand_on(state, principal, org, (project, environment, secret)).await?;
            mcp_servers::ServerAuth::SecretHeader
        }
        (Some(_), _, _) => {
            return Err(ApiError::validation(
                "`secret_id` takes its `project_id` and `environment_id` too",
            ));
        }
        (None, _, _) => mcp_servers::ServerAuth::None,
    };
    let response = mcp_servers::create(
        State(state.clone()),
        org,
        crate::api::extract::ApiJson(mcp_servers::NewMcpServer {
            slug: a.slug,
            display_name: a.name,
            catalog_key: a.catalog_id,
            url: a.url,
            credential: mcp_servers::ServerCredential {
                auth,
                // Signing in with OAuth takes a browser window: the console does it.
                flow_id: None,
                secret_id: a.secret_id,
                secret_version: None,
                header: a.header,
                template: a.template,
            },
            enabled: None,
            project_grant_max: None,
            default_access: None,
            icon: None,
        }),
    )
    .await?;
    Ok(server_result(&created_body(response).await?))
}

pub(super) async fn list_users(
    state: &AppState,
    principal: &McpPrincipal,
    a: PageArgs,
) -> Result<Value, ApiError> {
    let org = org_of(state, principal).await?;
    let q: PageParams = paging(a.cursor, a.limit)?;
    let Json(p) = members::list(State(state.clone()), org, ApiQuery(q)).await?;
    let items = p
        .items
        .into_iter()
        .map(|m| {
            json!({"user_id": m.user_id, "name": m.display_name, "email": m.email, "role": m.role,
                   "created_at": ts(m.created_at)})
        })
        .collect();
    Ok(page(items, p.next))
}

/// Invite someone as a member, as the person. The link's token is dropped here: it is mailed, or a user copies a link
/// from the console.
pub(super) async fn create_invite(
    state: &AppState,
    principal: &McpPrincipal,
    a: NewInviteArgs,
) -> Result<Value, ApiError> {
    let org = org_of(state, principal).await?;
    if state.mailer().is_none() || state.emailed_console_url().is_none() {
        return Err(ApiError::conflict(
            "this server sends no email, so a user invites in the Locksmith console and passes the link on",
        ));
    }
    let made = members::make_invite(
        state,
        org,
        None,
        members::NewInvite {
            email: a.email,
            role: OrgRole::Member,
            groups: Vec::new(),
            projects: Vec::new(),
        },
    )
    .await?;
    let next_step = if made.emailed {
        "The invite was emailed. It ends in 7 days."
    } else {
        "The email could not be sent. Ask an owner or admin to revoke this invite in the Locksmith console and \
         invite the address there, which shows a link to pass on."
    };
    Ok(
        json!({"invite_id": made.invite.id, "email": made.invite.email, "role": made.invite.role,
              "expires_at": ts(made.invite.expires_at), "emailed": made.emailed, "next_step": next_step}),
    )
}
