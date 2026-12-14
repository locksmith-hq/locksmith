//! Smith MCP's directory, second source (CV-8): the MCP Registry's remote servers the API mirrors
//! ([`crate::mcp_registry`]). Any member may list them; connecting one is the usual `POST /v1/mcp-servers` of a custom
//! server, which the gateway checks first.

use axum::Json;
use axum::extract::State;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use super::extract::ApiQuery;
use super::responses::ListErrors;
use crate::app::AppState;
use crate::auth::OrgBinding;
use crate::db::sql::{self, PgRow, Row};
use crate::mcp_registry;
use crate::problem::ApiError;

/// Most servers one call returns.
const MAX_LIMIT: i64 = 100;

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct McpRegistryFilter {
    /// Words to look for in the server's title, name or description.
    pub search: Option<String>,
    /// At most 100; default 30.
    pub limit: Option<i64>,
}

/// One server from the MCP Registry. Its text is the registry's, shown as text.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpRegistryServer {
    /// The directory's id for it.
    pub listing_id: String,
    /// The registry name, such as `com.example/notes`.
    pub name: String,
    pub title: String,
    /// Who published it: the GitHub account of an `io.github.*` name, else its domain.
    pub publisher: String,
    pub description: String,
    pub version: String,
    /// Its streamable HTTP endpoint.
    pub url: String,
    #[schema(required = true)]
    pub website_url: Option<String>,
    #[schema(required = true)]
    pub repository_url: Option<String>,
    /// The header it asks for, when it asks for one.
    #[schema(required = true)]
    pub header: Option<String>,
    /// Whether that header holds a credential, such as an API key.
    pub header_is_credential: bool,
    /// What the registry says to put in the header.
    #[schema(required = true)]
    pub header_hint: Option<String>,
    /// Its logo as a data URL (PNG, JPEG or WebP, checked by the API), or `null`.
    #[schema(required = true)]
    pub icon: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct McpRegistryList {
    pub items: Vec<McpRegistryServer>,
    /// When the mirror last read the registry; `null` before its first run or when it is off.
    #[schema(required = true)]
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub mirrored_at: Option<time::OffsetDateTime>,
}

/// The columns [`server_of`] reads.
pub(crate) const COLUMNS: &str = "key, name, title, description, version, url, website_url, repository_url, header, \
                                  header_secret, header_hint, icon, icon_type";

/// One mirrored row as the API serves it.
pub(crate) fn server_of(r: &PgRow) -> Result<McpRegistryServer, ApiError> {
    let name: String = r.try_get("name")?;
    let icon: Option<Vec<u8>> = r.try_get("icon")?;
    let icon_type: Option<String> = r.try_get("icon_type")?;
    Ok(McpRegistryServer {
        listing_id: r.try_get("key")?,
        publisher: mcp_registry::publisher(&name),
        name,
        title: r.try_get("title")?,
        description: r.try_get("description")?,
        version: r.try_get("version")?,
        url: r.try_get("url")?,
        website_url: r.try_get("website_url")?,
        repository_url: r.try_get("repository_url")?,
        header: r.try_get("header")?,
        header_is_credential: r.try_get("header_secret")?,
        header_hint: r.try_get("header_hint")?,
        icon: match (icon, icon_type) {
            (Some(b), Some(t)) => Some(format!("data:{t};base64,{}", B64.encode(b))),
            _ => None,
        },
    })
}

/// `%`, `_` and `\` as themselves in a `LIKE` pattern.
fn like_text(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

#[utoipa::path(
    get,
    path = "/v1/mcp-registry",
    operation_id = "list_mcp_registry",
    tag = "mcp",
    summary = "Remote servers from the MCP Registry",
    description = "The MCP Registry's remote servers the API mirrors once a day, by title. Empty when the mirror is \
                   off or has not run.",
    params(McpRegistryFilter),
    responses(
        (status = 200, description = "OK", body = McpRegistryList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(filter): ApiQuery<McpRegistryFilter>,
) -> Result<Json<McpRegistryList>, ApiError> {
    let limit = filter.limit.unwrap_or(30);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(ApiError::validation(format!(
            "`limit` must be 1 to {MAX_LIMIT}"
        )));
    }
    let search = filter
        .search
        .map(|s| s.trim().chars().take(100).collect::<String>())
        .filter(|s| !s.is_empty());
    let list = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let words: Vec<String> = search
                    .iter()
                    .flat_map(|s| s.split_whitespace())
                    .take(8)
                    .map(|w| format!("%{}%", like_text(&w.to_lowercase())))
                    .collect();
                let rows = sql::query(
                    "SELECT key, name, title, description, version, url, website_url, repository_url, header, \
                       header_secret, header_hint, icon, icon_type FROM mcp_registry_servers \
                     WHERE removed_at IS NULL AND NOT EXISTS ( \
                       SELECT 1 FROM unnest($1::text[]) AS w(p) \
                       WHERE lower(title || ' ' || name || ' ' || description) NOT LIKE w.p) \
                     ORDER BY (icon IS NULL), lower(title), name LIMIT $2",
                )
                .bind(&words)
                .bind(limit)
                .fetch_all(&mut *c)
                .await?;
                let mirrored_at: Option<time::OffsetDateTime> =
                    sql::query_scalar("SELECT max(mirrored_at) FROM mcp_registry_servers")
                        .fetch_one(&mut *c)
                        .await?;
                let items = rows
                    .iter()
                    .map(server_of)
                    .collect::<Result<Vec<_>, ApiError>>()?;
                Ok::<_, ApiError>(McpRegistryList { items, mirrored_at })
            })
        })
        .await?;
    Ok(Json(list))
}
