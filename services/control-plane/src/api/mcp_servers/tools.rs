//! A server's tools, as it listed them, and an admin's review of each.

use super::*;

// ---------------------------------------------------------------------------------------------------------------
// Tools

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ToolRisk {
    /// No person has looked at it: a rule by risk does not cover it.
    Unreviewed,
    Read,
    Write,
    Destructive,
}

impl From<Risk> for ToolRisk {
    fn from(r: Risk) -> Self {
        match r {
            Risk::Unreviewed => Self::Unreviewed,
            Risk::Read => Self::Read,
            Risk::Write => Self::Write,
            Risk::Destructive => Self::Destructive,
        }
    }
}

impl From<ToolRisk> for Risk {
    fn from(r: ToolRisk) -> Self {
        match r {
            ToolRisk::Unreviewed => Self::Unreviewed,
            ToolRisk::Read => Self::Read,
            ToolRisk::Write => Self::Write,
            ToolRisk::Destructive => Self::Destructive,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct McpTool {
    pub name: String,
    #[schema(required = true)]
    pub title: Option<String>,
    /// The tool's description as the server last gave it (at most 2000 characters), refreshed each time the gateway
    /// lists the tools. The server's own words: untrusted, shown as plain text, with characters that hide or reorder
    /// others written out (`\u{202e}`). `null` when it gave none, or before
    /// the gateway first sent it.
    #[schema(required = true)]
    pub description: Option<String>,
    /// What the description said before the server changed it (see `changed_at`), so a review can show the old text
    /// next to the new. Further changes before anyone reviews it keep this text, so it stays the last text a review
    /// saw (or the first the gateway saw). The server's own words: untrusted, shown as plain text. `null` when it
    /// never changed, or when the gateway had not sent the text before the change.
    #[schema(required = true)]
    pub previous_description: Option<String>,
    /// What the server says about the tool; a hint, not a review.
    #[schema(required = true)]
    pub read_only_hint: Option<bool>,
    #[schema(required = true)]
    pub destructive_hint: Option<bool>,
    pub risk: ToolRisk,
    #[schema(required = true)]
    pub reviewed_by: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub reviewed_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub first_seen: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub last_seen: OffsetDateTime,
    /// What the server's hints were when a review last saw them, or first; `null` before `hints_changed_at` is set, and
    /// for a hint the server did not give.
    #[schema(required = true)]
    pub previous_read_only_hint: Option<bool>,
    #[schema(required = true)]
    pub previous_destructive_hint: Option<bool>,
    /// When the server last changed, added or removed a hint. Newer than `reviewed_at`: it waits for a review.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub hints_changed_at: Option<OffsetDateTime>,
    /// When the server last changed the tool's input schema in a way that can refuse a call that worked. Newer than
    /// `reviewed_at`: it waits for a review.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub schema_changed_at: Option<OffsetDateTime>,
    /// What that change was, one line per parameter (`path: now required`), at most 20. The names are the server's own:
    /// untrusted, shown as plain text, with characters that hide or reorder others written out.
    pub schema_changes: Vec<String>,
    /// Every parameter that differs from what a review last saw, also one that refuses no call, at most 20, those that
    /// can refuse a call first. Empty unless `schema_changed_at` is set.
    pub parameter_changes: Vec<crate::mcp_schema::McpParameterChange>,
    /// When the server last changed the tool's description. Newer than `reviewed_at`: it waits for a review.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub changed_at: Option<OffsetDateTime>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct McpToolList {
    pub items: Vec<McpTool>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ToolReview {
    pub risk: ToolRisk,
}

pub(super) fn risk_of(r: &PgRow, column: &str) -> Result<Risk, ApiError> {
    let s: String = r.try_get(column)?;
    Risk::parse(&s).ok_or_else(|| ApiError::bare(Kind::Internal))
}

pub(super) fn json(text: &str) -> Result<serde_json::Value, ApiError> {
    serde_json::from_str(text).map_err(|_| ApiError::bare(Kind::Internal))
}

fn tool_from_row(r: &PgRow) -> Result<McpTool, ApiError> {
    let schema_changed_at: Option<OffsetDateTime> = r.try_get("schema_changed_at")?;
    let current: Option<String> = r.try_get("input_schema")?;
    let previous: Option<String> = r.try_get("previous_input_schema")?;
    let (schema_changes, parameter_changes) = match (schema_changed_at, previous, current) {
        (Some(_), Some(old), Some(new)) => {
            let (old, new) = (json(&old)?, json(&new)?);
            (
                crate::mcp_schema::breaks(&old, &new),
                crate::mcp_schema::parameter_changes(&old, &new),
            )
        }
        _ => (Vec::new(), Vec::new()),
    };
    // The server's own words, read by the person who reviews the tool: nothing in them stays hidden.
    let shown = |column: &str| -> Result<Option<String>, ApiError> {
        let text: Option<String> = r.try_get(column)?;
        Ok(text.as_deref().map(ls_mcp_server::upstream::visible))
    };
    Ok(McpTool {
        name: r.try_get("name")?,
        title: shown("title")?,
        description: shown("description")?,
        previous_description: shown("previous_description")?,
        read_only_hint: r.try_get("read_only_hint")?,
        destructive_hint: r.try_get("destructive_hint")?,
        risk: risk_of(r, "risk")?.into(),
        reviewed_by: r.try_get("reviewed_by")?,
        reviewed_at: r.try_get("reviewed_at")?,
        first_seen: utc(r, "first_seen")?,
        last_seen: utc(r, "last_seen")?,
        changed_at: r.try_get("changed_at")?,
        previous_read_only_hint: r.try_get("previous_read_only_hint")?,
        previous_destructive_hint: r.try_get("previous_destructive_hint")?,
        hints_changed_at: r.try_get("hints_changed_at")?,
        schema_changed_at,
        schema_changes,
        parameter_changes,
    })
}

#[utoipa::path(
    get,
    path = "/v1/mcp-servers/{server_id}/tools",
    operation_id = "list_mcp_server_tools",
    tag = "mcp",
    summary = "The tools the gateway has seen on a server",
    params(("server_id" = String, Path, description = "Server id")),
    responses(
        (status = 200, description = "By name", body = McpToolList),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn tools(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
) -> Result<Json<McpToolList>, ApiError> {
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                load_server(c, server_id, false).await?;
                let rows = sql::query(concat!(
                    "SELECT ",
                    tool_columns!(),
                    " FROM mcp_server_tools WHERE server_id = $1 ORDER BY name LIMIT $2"
                ))
                .bind(server_id)
                .bind(MAX_TOOLS as i64)
                .fetch_all(c)
                .await?;
                rows.iter()
                    .map(tool_from_row)
                    .collect::<Result<Vec<_>, _>>()
            })
        })
        .await?;
    Ok(Json(McpToolList { items }))
}

/// Owners, admins and the server's stewards review a tool. A tool the gateway has not seen is a `404`.
#[utoipa::path(
    put,
    path = "/v1/mcp-servers/{server_id}/tools/{tool}/risk",
    operation_id = "review_mcp_tool",
    tag = "mcp",
    summary = "Set a tool's risk",
    params(
        ("server_id" = String, Path, description = "Server id"),
        ("tool" = String, Path, description = "Tool name"),
    ),
    request_body = ToolReview,
    responses(
        (status = 200, description = "OK", body = McpTool),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn review(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((server_id, tool)): ApiPath<(Uuid, String)>,
    ApiJson(input): ApiJson<ToolReview>,
) -> Result<Json<McpTool>, ApiError> {
    let tool_text = Text::parse(&tool).map_err(|_| ApiError::not_found())?;
    let risk: Risk = input.risk.into();
    let risk_text = Text::parse(risk.as_str()).map_err(|_| ApiError::bare(Kind::Internal))?;
    let reviewed = risk != Risk::Unreviewed;
    let row = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let server = load_server(c, server_id, false).await?;
                if power(c, &org, server.steward_group_id).await? == Power::Member {
                    return Err(org.refused(Permission::McpRules, ApiError::forbidden()));
                }
                let row = sql::query(concat!(
                    "UPDATE mcp_server_tools SET risk = $3, \
                     reviewed_by = CASE WHEN $4 THEN $5 END, reviewed_at = CASE WHEN $4 THEN now() END \
                     WHERE server_id = $1 AND name = $2 RETURNING ",
                    tool_columns!()
                ))
                .bind(server_id)
                .bind(&tool)
                .bind(risk.as_str())
                .bind(reviewed)
                .bind(org.user)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let event =
                    audit::mcp_tool_reviewed(org.actor(), org.org_id, server_id, tool_text, risk_text);
                audit::append(c, org.org_id, &event).await?;
                tool_from_row(&row)
            })
        })
        .await?;
    Ok(Json(row))
}
