//! Smith MCP's "paste an address": before an owner or admin fills in a form, the gateway tries the URL with no
//! credential and the API says what it found: whether the server needs no sign-in (and its tools), a key, or an
//! OAuth sign-in; and the name, logo and header the curated directory or the MCP Registry gives for that URL.
//!
//! The try is a check like Connect's (`mcp_server_checks`, run by the gateway through its egress rules), with no
//! credential: nothing of the workspace's leaves. Each try is in the audit log (`mcp.server_checked`).

use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::extract::ApiJson;
use super::mcp_registry::{self as registry_api, McpRegistryServer};
use super::mcp_servers::{
    check_failed, is_admin, note_check, outcome_slug, seen_tools, server_url,
};
use super::responses::WriteErrors;
use crate::app::AppState;
use crate::auth::OrgBinding;
use crate::db::sql;
use crate::mcp_catalog;
use crate::mcp_check;
use crate::problem::{ApiError, Kind};

/// Longest slug the API takes.
const MAX_SLUG: usize = 32;

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpProbeRequest {
    /// The server's streamable HTTP endpoint, `https` only.
    pub url: String,
}

/// How the server signs agents in, as the try found it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpSignIn {
    /// It answered with no credential: connect it with `auth: none`.
    None,
    /// It refused the try (HTTP 401 or 403): it takes a key in a header.
    Key,
    /// It asked for an OAuth sign-in, which Locksmith does not support yet.
    Oauth,
}

/// A tool an open server listed.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpProbeTool {
    pub name: String,
    #[schema(required = true)]
    pub title: Option<String>,
    #[schema(required = true)]
    pub description: Option<String>,
    #[schema(required = true)]
    pub read_only_hint: Option<bool>,
    #[schema(required = true)]
    pub destructive_hint: Option<bool>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct McpProbe {
    pub url: String,
    pub sign_in: McpSignIn,
    /// The tools it listed when it needs no sign-in; empty otherwise.
    pub tools: Vec<McpProbeTool>,
    /// The curated directory's entry for this URL: connect it with this `catalog_key`.
    #[schema(required = true)]
    pub catalog_key: Option<&'static str>,
    /// The MCP Registry's entry for this URL, with its logo and header.
    #[schema(required = true)]
    pub registry: Option<McpRegistryServer>,
    /// A name to show, from the directory, the registry or the host.
    pub display_name: String,
    /// A free slug made from that name.
    pub slug: String,
}

/// A name from the host: `mcp.notes.example.com` reads "Notes".
fn name_from_host(url: &str) -> String {
    let host = url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default();
    let label = host
        .split('.')
        .find(|l| !matches!(*l, "mcp" | "www" | "api" | "app" | ""))
        .unwrap_or("server");
    let mut cs = label.chars();
    match cs.next() {
        Some(f) => f.to_uppercase().chain(cs).collect(),
        None => "Server".to_owned(),
    }
}

/// A slug from a name: lowercase letters, digits and single hyphens.
fn slug_of(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars().flat_map(char::to_lowercase) {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    let out: String = out
        .trim_end_matches('-')
        .chars()
        .take(MAX_SLUG - 3)
        .collect();
    let out = out.trim_end_matches('-').to_owned();
    if out.is_empty() {
        "server".to_owned()
    } else {
        out
    }
}

#[utoipa::path(
    post,
    path = "/v1/mcp-servers/probe",
    operation_id = "probe_mcp_server",
    tag = "mcp",
    summary = "Try an MCP server's address before connecting it",
    description = "Owners and admins. The gateway tries the URL with no credential: the answer says whether the \
                   server needs no sign-in (with its tools), a key or an OAuth sign-in, and what the curated \
                   directory or the MCP Registry knows about that URL. Nothing is saved but the audited try. A URL \
                   that cannot be reached is a `422` with the reason.",
    request_body = McpProbeRequest,
    responses(
        (status = 200, description = "OK", body = McpProbe),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn probe(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<McpProbeRequest>,
) -> Result<Json<McpProbe>, ApiError> {
    if !is_admin(&org) {
        return Err(ApiError::forbidden());
    }
    let url = input.url.trim().to_owned();
    server_url(&url)?;
    let checker = state.mcp_check().cloned().ok_or_else(|| {
        ApiError::new(
            Kind::Unavailable,
            "trying an MCP server needs the gateway, and none is set up (LOCKSMITH_GATEWAY_URL)",
        )
    })?;
    let catalog = mcp_catalog::by_url(&url);
    let at = url.clone();
    let (check_id, registry, taken) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let check_id: uuid::Uuid = sql::query_scalar(
                    "INSERT INTO mcp_server_checks (org_id, url, auth, created_by) \
                     VALUES ($1, $2, 'none', $3) RETURNING id",
                )
                .bind(org.org_id)
                .bind(&at)
                .bind(org.user)
                .fetch_one(&mut *c)
                .await?;
                let text = sqlx_core::sql_str::AssertSqlSafe(format!(
                    "SELECT {} FROM mcp_registry_servers WHERE removed_at IS NULL \
                       AND lower(rtrim(url, '/')) = lower(rtrim($1, '/')) ORDER BY name LIMIT 1",
                    registry_api::COLUMNS
                ));
                let registry = sql::query(text)
                    .bind(&at)
                    .fetch_optional(&mut *c)
                    .await?
                    .map(|r| registry_api::server_of(&r))
                    .transpose()?;
                let taken: Vec<String> = sql::query_scalar("SELECT slug FROM mcp_servers")
                    .fetch_all(&mut *c)
                    .await?;
                Ok::<_, ApiError>((check_id, registry, taken))
            })
        })
        .await?;
    let display_name = catalog
        .map(|e| e.display_name.to_owned())
        .or_else(|| registry.as_ref().map(|r| r.title.clone()))
        .unwrap_or_else(|| name_from_host(&url));
    let base = slug_of(&display_name);
    let slug = std::iter::once(base.clone())
        .chain((2..100).map(|n| format!("{base}-{n}")))
        .find(|s| !taken.contains(s))
        .unwrap_or(base);
    let (sign_in, tools) = match checker.run(org.org_id, check_id).await {
        Ok(mcp_check::Outcome::Tools(tools)) => {
            note_check(&state, &org, check_id, None, "ok").await?;
            let tools = seen_tools(tools)
                .into_iter()
                .map(|t| McpProbeTool {
                    name: t.name,
                    title: t.title,
                    description: t.description,
                    read_only_hint: t.read_only_hint,
                    destructive_hint: t.destructive_hint,
                })
                .collect();
            (McpSignIn::None, tools)
        }
        Ok(mcp_check::Outcome::Failed(reason)) => {
            note_check(&state, &org, check_id, None, &outcome_slug(&reason)).await?;
            match reason.as_str() {
                "upstream_unauthorized" => (McpSignIn::Key, Vec::new()),
                "upstream_oauth_required" => (McpSignIn::Oauth, Vec::new()),
                _ => return Err(ApiError::unprocessable(check_failed(&reason))),
            }
        }
        Err(e) => {
            tracing::warn!(check.id = %check_id, reason = e.reason(), "mcp server probe failed");
            note_check(&state, &org, check_id, None, "gateway_unavailable").await?;
            return Err(ApiError::new(
                Kind::Unavailable,
                "the gateway did not answer: try again",
            ));
        }
    };
    // The curated directory knows better than the try for a server it lists as OAuth only.
    let sign_in = if catalog.is_some_and(|e| e.oauth_only) {
        McpSignIn::Oauth
    } else {
        sign_in
    };
    Ok(Json(McpProbe {
        url,
        sign_in,
        tools,
        catalog_key: catalog.map(|e| e.key),
        registry,
        display_name,
        slug,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_and_slug_come_from_the_host() {
        assert_eq!(name_from_host("https://mcp.notes.example.com/mcp"), "Notes");
        assert_eq!(name_from_host("https://api.linear.app/mcp"), "Linear");
        assert_eq!(slug_of("Team Notes (beta)"), "team-notes-beta");
        assert_eq!(slug_of("!!!"), "server");
        assert!(slug_of(&"a".repeat(80)).len() <= MAX_SLUG - 3);
    }
}
