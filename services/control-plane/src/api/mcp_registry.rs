//! Smith MCP's directory, second source (CV-8): the MCP Registry's remote servers, read live a page at a time
//! ([`crate::mcp_registry_live`]), or from the API's daily mirror ([`crate::mcp_registry`]) when the registry cannot be
//! reached or knows no server by that name (the mirror searches descriptions too). Any member may list them; connecting one is the usual `POST /v1/mcp-servers` of a custom
//! server, which the gateway checks first.

use std::collections::HashMap;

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
use crate::mcp_registry_live::Ask;
use crate::problem::{ApiError, Kind};

/// Most servers one call returns.
const MAX_LIMIT: i64 = 100;
/// Longest cursor taken back: a server's name (201) and version (64) with room to spare.
const MAX_CURSOR: usize = 512;
/// The registry refuses a shorter search.
const MIN_LIVE_SEARCH: usize = 3;
/// What a cursor starts with: the registry's own cursor follows, or the mirror's offset.
const LIVE: &str = "r:";
const MIRROR: &str = "m:";

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct McpRegistryFilter {
    /// Words to look for in the server's name. The registry takes at least 3 characters: a shorter search finds only
    /// what the API mirrored.
    pub search: Option<String>,
    /// At most 100; default 30.
    pub limit: Option<i64>,
    /// `next_cursor` of the page before.
    pub cursor: Option<String>,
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
    pub publisher_proof: McpPublisherProof,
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
    /// When its entry in the registry last changed.
    #[schema(required = true, value_type = Option<String>, format = DateTime)]
    #[serde(with = "time::serde::rfc3339::option")]
    pub updated_at: Option<time::OffsetDateTime>,
    /// Its publisher marked it deprecated.
    pub deprecated: bool,
    /// What the publisher says about that, such as the server that replaces it.
    #[schema(required = true)]
    pub deprecation_note: Option<String>,
}

/// What the publisher proved to the registry before it could publish under its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpPublisherProof {
    /// That it owns the domain.
    Domain,
    /// That it owns the GitHub account or organization.
    Github,
}

fn proof_of(name: &str) -> McpPublisherProof {
    if mcp_registry::on_github(name) {
        McpPublisherProof::Github
    } else {
        McpPublisherProof::Domain
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct McpRegistryList {
    pub items: Vec<McpRegistryServer>,
    /// Pass it as `cursor` for the next page; `null` on the last one. A page may hold fewer servers than `limit`, or
    /// none, and still have a next one.
    #[schema(required = true)]
    pub next_cursor: Option<String>,
    /// When the mirror this page came from last read the registry; `null` for a page read live.
    #[schema(required = true)]
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub mirrored_at: Option<time::OffsetDateTime>,
}

/// The columns [`server_of`] reads.
pub(crate) const COLUMNS: &str = "key, name, title, description, version, url, website_url, repository_url, header, \
                                  header_secret, header_hint, icon, icon_type, registry_updated_at";

/// One mirrored row as the API serves it.
pub(crate) fn server_of(r: &PgRow) -> Result<McpRegistryServer, ApiError> {
    let name: String = r.try_get("name")?;
    let icon: Option<Vec<u8>> = r.try_get("icon")?;
    let icon_type: Option<String> = r.try_get("icon_type")?;
    Ok(McpRegistryServer {
        listing_id: r.try_get("key")?,
        publisher: mcp_registry::publisher(&name),
        publisher_proof: proof_of(&name),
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
            (Some(b), Some(t)) => Some(data_url(&t, &b)),
            _ => None,
        },
        updated_at: r.try_get("registry_updated_at")?,
        // The mirror keeps no deprecated server.
        deprecated: false,
        deprecation_note: None,
    })
}

/// Servers read live, with the logos the mirror already fetched and checked.
async fn with_icons(
    state: &AppState,
    org: OrgBinding,
    entries: Vec<mcp_registry::Entry>,
) -> Result<Vec<McpRegistryServer>, ApiError> {
    let keys: Vec<String> = entries.iter().map(|e| e.key.clone()).collect();
    let icons: Vec<(String, Vec<u8>, String)> = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                Ok::<_, ApiError>(
                    sql::query_as(
                        "SELECT key, icon, icon_type FROM mcp_registry_servers \
                         WHERE key = ANY($1) AND icon IS NOT NULL",
                    )
                    .bind(&keys)
                    .fetch_all(&mut *c)
                    .await?,
                )
            })
        })
        .await?;
    let mut icons: HashMap<String, String> = icons
        .into_iter()
        .map(|(key, bytes, kind)| (key, data_url(&kind, &bytes)))
        .collect();
    Ok(entries
        .into_iter()
        .map(|e| McpRegistryServer {
            icon: icons.remove(&e.key),
            listing_id: e.key,
            publisher: mcp_registry::publisher(&e.name),
            publisher_proof: proof_of(&e.name),
            name: e.name,
            title: e.title,
            description: e.description,
            version: e.version,
            url: e.url,
            website_url: e.website_url,
            repository_url: e.repository_url,
            header: e.header,
            header_is_credential: e.header_secret,
            header_hint: e.header_hint,
            updated_at: e.updated_at,
            deprecated: e.deprecated,
            deprecation_note: e.deprecation_note,
        })
        .collect())
}

fn data_url(kind: &str, bytes: &[u8]) -> String {
    format!("data:{kind};base64,{}", B64.encode(bytes))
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
    description = "The MCP Registry's remote servers, a page at a time, searched by name. When the registry cannot be \
                   reached, the servers the API mirrors once a day. Empty when the registry is turned off.",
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
    let bad_cursor = || ApiError::validation("`cursor` is not one this list returned");
    // Which source a page came from is in its cursor, so a list never changes source part way.
    let (live_cursor, offset) = match filter.cursor.as_deref() {
        None => (None, None),
        Some(c) if c.len() > MAX_CURSOR => return Err(bad_cursor()),
        Some(c) => match (c.strip_prefix(LIVE), c.strip_prefix(MIRROR)) {
            (Some(at), _) if !at.is_empty() => (Some(at), None),
            (_, Some(n)) => (None, Some(n.parse::<u32>().map_err(|_| bad_cursor())?)),
            _ => return Err(bad_cursor()),
        },
    };
    // The registry matches one run of characters of a name, and names have dashes where people type spaces.
    let live_search = search
        .as_deref()
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join("-"));
    let too_short = live_search
        .as_ref()
        .is_some_and(|s| s.chars().count() < MIN_LIVE_SEARCH);
    if offset.is_none()
        && !too_short
        && let Some(live) = state.mcp_registry()
    {
        let ask = Ask {
            search: live_search.as_deref(),
            cursor: live_cursor,
            limit,
        };
        match live.page(org.org_id, ask).await {
            Some((entries, next)) if !entries.is_empty() || next.is_some() => {
                return Ok(Json(McpRegistryList {
                    items: with_icons(&state, org, entries).await?,
                    next_cursor: next.map(|c| format!("{LIVE}{c}")),
                    mirrored_at: None,
                }));
            }
            // Nothing by that name, or no way to the registry: the mirror may know some.
            _ if live_cursor.is_none() => {}
            Some(_) => {
                return Ok(Json(McpRegistryList {
                    items: Vec::new(),
                    next_cursor: None,
                    mirrored_at: None,
                }));
            }
            None => {
                return Err(ApiError::new(
                    Kind::Unavailable,
                    "the MCP Registry did not answer: try again",
                ));
            }
        }
    }
    let offset = i64::from(offset.unwrap_or(0));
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
                       header_secret, header_hint, icon, icon_type, registry_updated_at FROM mcp_registry_servers \
                     WHERE removed_at IS NULL AND NOT EXISTS ( \
                       SELECT 1 FROM unnest($1::text[]) AS w(p) \
                       WHERE lower(title || ' ' || name || ' ' || description) NOT LIKE w.p) \
                     ORDER BY (icon IS NULL), lower(title), name LIMIT $2 OFFSET $3",
                )
                .bind(&words)
                // One more than asked says whether there is a next page.
                .bind(limit + 1)
                .bind(offset)
                .fetch_all(&mut *c)
                .await?;
                let mirrored_at: Option<time::OffsetDateTime> =
                    sql::query_scalar("SELECT max(mirrored_at) FROM mcp_registry_servers")
                        .fetch_one(&mut *c)
                        .await?;
                let more = rows.len() as i64 > limit;
                let items = rows
                    .iter()
                    .take(limit as usize)
                    .map(server_of)
                    .collect::<Result<Vec<_>, ApiError>>()?;
                Ok::<_, ApiError>(McpRegistryList {
                    items,
                    next_cursor: more.then(|| format!("{MIRROR}{}", offset + limit)),
                    mirrored_at,
                })
            })
        })
        .await?;
    Ok(Json(list))
}
