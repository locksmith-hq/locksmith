//! The connections a user gave, and changing what each may do.

use super::*;

/// An app a person authorized on the hub MCP. Never carries a token.
#[derive(Debug, Serialize, ToSchema)]
pub struct HubConnectionView {
    pub id: Uuid,
    /// The person it acts for.
    pub user_id: Uuid,
    pub user_email: Option<String>,
    /// As the app registered itself; may be empty.
    pub client_name: String,
    pub levels: BTreeMap<String, String>,
    pub places: Vec<Place>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub authorized_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub expires_at: OffsetDateTime,
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_used_at: Option<OffsetDateTime>,
}

pub(super) async fn view(
    c: &mut PgConnection,
    id: Uuid,
) -> Result<Option<HubConnectionView>, ApiError> {
    let Some((conn, active)) = connections::load(c, id).await? else {
        return Ok(None);
    };
    if !active {
        return Ok(None);
    }
    let row = sql::query(
        "SELECT h.authorized_at, h.last_used_at, u.email FROM hub_connections h \
         LEFT JOIN users u ON u.id = h.user_id WHERE h.id = $1",
    )
    .bind(id)
    .fetch_one(&mut *c)
    .await?;
    Ok(Some(HubConnectionView {
        id: conn.id,
        user_id: conn.user_id,
        user_email: row.try_get("email")?,
        client_name: conn.client_name,
        levels: levels_out(&conn.levels),
        places: conn.places,
        authorized_at: row.try_get("authorized_at")?,
        expires_at: conn.expires_at,
        last_used_at: row.try_get("last_used_at")?,
    }))
}

/// `404` unless the caller may change connection `id`: their own, or anyone's with `agents.stop`. Returns whether it
/// is their own.
async fn may_manage(c: &mut PgConnection, org: &OrgBinding, id: Uuid) -> Result<bool, ApiError> {
    let owner: Option<Uuid> = sql::query_scalar(
        "SELECT user_id FROM hub_connections WHERE id = $1 AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(id)
    .fetch_optional(&mut *c)
    .await?;
    let owner = owner.ok_or_else(ApiError::not_found)?;
    let own = org.user == Some(owner);
    if own || org.has(Permission::AgentsStop) {
        Ok(own)
    } else {
        Err(ApiError::not_found())
    }
}

/// The workspace's limits on what authorized apps may have: what every member's Authorize page and every app's
/// calls are held to. Setting them is a paid feature.
#[utoipa::path(
    get,
    path = "/v1/mcp/limits",
    operation_id = "get_hub_access_limits",
    tag = "mcp",
    summary = "The workspace's limits on what apps authorized on the hub MCP may do",
    responses(
        (status = 200, description = "The limits; an area left out has none", body = crate::hub_limits::LimitsView),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_limits(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<crate::hub_limits::LimitsView>, ApiError> {
    let limits = state
        .db()
        .with_org(org, |c| {
            Box::pin(async move { crate::hub_limits::load(c).await })
        })
        .await?;
    Ok(Json((&limits).into()))
}

/// Changes by authorized apps that wait for, or were given, a person's decision, newest first (the last 30 days, at
/// most 200): the caller's own apps', or everyone's for an owner or admin. Deciding is a paid feature.
#[utoipa::path(
    get,
    path = "/v1/mcp/call-approvals",
    operation_id = "list_hub_call_approvals",
    tag = "mcp",
    summary = "List changes by apps authorized on the hub MCP that wait for approval",
    responses(
        (status = 200, description = "Approvals, newest first", body = crate::hub_approvals::CallApprovalList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_call_approvals(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<crate::hub_approvals::CallApprovalList>, ApiError> {
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { crate::hub_approvals::list(c, &org).await })
        })
        .await?;
    Ok(Json(crate::hub_approvals::CallApprovalList { items }))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct HubConnectionList {
    pub items: Vec<HubConnectionView>,
}

/// The active apps authorized on the hub MCP: the caller's own, or everyone's for an owner or admin.
#[utoipa::path(
    get,
    path = "/v1/mcp/connections",
    operation_id = "list_hub_connections",
    tag = "mcp",
    summary = "List the apps people authorized on the hub MCP",
    responses(
        (status = 200, description = "Active connections", body = HubConnectionList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_connections(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<HubConnectionList>, ApiError> {
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let everyone = org.has(Permission::AgentsView);
                let ids: Vec<Uuid> = sql::query_scalar(
                    "SELECT id FROM hub_connections WHERE revoked_at IS NULL AND expires_at > now() \
                       AND ($1 OR user_id = $2) ORDER BY authorized_at DESC LIMIT 500",
                )
                .bind(everyone)
                .bind(org.user)
                .fetch_all(&mut *c)
                .await?;
                let mut items = Vec::with_capacity(ids.len());
                for id in ids {
                    if let Some(v) = view(c, id).await? {
                        items.push(v);
                    }
                }
                Ok::<_, ApiError>(items)
            })
        })
        .await?;
    Ok(Json(HubConnectionList { items }))
}

/// A change to what an authorized app may do. Unset fields stay as they are.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HubConnectionPatch {
    #[serde(default)]
    pub levels: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub places: Option<Vec<Place>>,
}

/// Change what an app may do. The person changes their own within their role; an owner or admin may only narrow
/// someone else's. Its 60 days are not started again (only an Authorize does that).
#[utoipa::path(
    patch,
    path = "/v1/mcp/connections/{connection_id}",
    operation_id = "update_hub_connection",
    tag = "mcp",
    summary = "Change what an authorized app may do on the hub MCP",
    params(("connection_id" = Uuid, Path, description = "Connection id")),
    request_body = HubConnectionPatch,
    responses(
        (status = 200, description = "The connection", body = HubConnectionView),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn update_connection(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(patch): ApiJson<HubConnectionPatch>,
) -> Result<Json<HubConnectionView>, ApiError> {
    let st = state.clone();
    let view = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let own = may_manage(c, &org, id).await?;
                let Some((conn, _)) = connections::load(c, id).await? else {
                    return Err(ApiError::not_found());
                };
                // The person's role now bounds what their app may have; an owner or admin narrowing someone
                // else's stays within what it had.
                let person_role: Option<String> = sql::query_scalar(
                    "SELECT role FROM memberships WHERE user_id = $1 AND org_id = $2",
                )
                .bind(conn.user_id)
                .bind(org.org_id)
                .fetch_optional(&mut *c)
                .await?;
                let role = person_role
                    .as_deref()
                    .and_then(crate::auth::OrgRole::parse)
                    .map(crate::hub_step_up::role_of)
                    .ok_or_else(ApiError::not_found)?;
                let levels = match &patch.levels {
                    Some(l) => parse_levels(l, role)?,
                    None => conn.levels.clone(),
                };
                if levels.is_empty() {
                    return Err(ApiError::validation("an app keeps at least one area; remove it instead"));
                }
                let limits = crate::hub_limits::load(c).await?;
                // Only a raise is held to the limit: an app authorized before an owner lowered it keeps what it had
                // here (every call is checked against the limit anyway), so narrowing its places or levels still
                // works.
                if levels
                    .iter()
                    .any(|(a, l)| !l.within(limits.cap(*a, false)) && !l.within(conn.level(*a)))
                {
                    return Err(ApiError::validation(
                        "`levels` asks for more than this workspace lets apps have",
                    ));
                }
                let places = match &patch.places {
                    Some(p) if own => check_places(c, &st, org, p).await?,
                    Some(p) => {
                        let mut p = p.clone();
                        p.sort();
                        p.dedup();
                        if p.is_empty() {
                            return Err(ApiError::validation("choose at least one environment"));
                        }
                        p
                    }
                    None => conn.places.clone(),
                };
                if !own && !narrows(&conn, &levels, &places) {
                    return Err(ApiError::new(
                        Kind::Forbidden,
                        "you can narrow or remove someone else's app, not give it more; they can authorize more themselves",
                    ));
                }
                sql::query("UPDATE hub_connections SET levels = $2::jsonb, updated_at = now() WHERE id = $1")
                    .bind(id)
                    .bind(connections::levels_json(&levels).to_string())
                    .execute(&mut *c)
                    .await?;
                connections::set_places(c, org.org_id, id, &places).await?;
                audit::append(
                    c,
                    org.org_id,
                    &audit::mcp_connection(kind::MCP_CONNECTION_CHANGED, org.actor(), org.org_id, id),
                )
                .await?;
                view(c, id).await?.ok_or_else(ApiError::not_found)
            })
        })
        .await?;
    Ok(Json(view))
}

/// Remove an authorized app: its tokens stop working on their next use. Removing it again is a `404`.
#[utoipa::path(
    post,
    path = "/v1/mcp/connections/{connection_id}/revoke",
    operation_id = "revoke_hub_connection",
    tag = "mcp",
    summary = "Remove an app authorized on the hub MCP",
    params(("connection_id" = Uuid, Path, description = "Connection id")),
    responses(
        (status = 204, description = "Removed"),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn revoke_connection(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<axum::http::StatusCode, ApiError> {
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                may_manage(c, &org, id).await?;
                remove(c, org.org_id, org.actor(), id).await
            })
        })
        .await?;
    tracing::info!(hub_connection_id = %id, "hub app removed");
    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// End connection `id` and record it (also when its client is revoked on the Clients page).
pub(crate) async fn remove(
    c: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    id: Uuid,
) -> Result<(), ApiError> {
    if connections::revoke(c, id).await? {
        crate::hub_approvals::end_of_connection(c, org_id, actor, id).await?;
        audit::append(
            c,
            org_id,
            &audit::mcp_connection(kind::MCP_CONNECTION_REMOVED, actor, org_id, id),
        )
        .await?;
    }
    Ok(())
}
