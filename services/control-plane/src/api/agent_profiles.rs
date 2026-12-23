//! `GET /v1/agent-profiles`: what Locksmith knows about each agent of the workspace (migration
//! 0040), for the Agents and Sessions pages. Read in the request's tenant transaction, so
//! row-level security keeps it to the workspace. Any member may read it; addresses and
//! User-Agents are personal data, shown only to an owner or admin
//! (a holder of `agents.view`). Never a token or a secret value.
//!
//! An agent connected before profiles existed has no row: its person comes from its sign-in
//! code (`created_by`).

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::CursorParams;
use super::extract::ApiQuery;
use super::responses::ListErrors;
use crate::app::AppState;
use crate::auth::OrgBinding;
use crate::authz::Permission;
use crate::client_product::client_product;
use crate::db::sql::{self, PgRow, Row};
use crate::problem::ApiError;

/// Most agents in one page.
const MAX_LISTED: i64 = 1000;

#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentType {
    /// A person connected it from an MCP client and it acts with their access.
    Person,
    /// An agent identity: its own credential, no user behind it.
    AgentIdentity,
}

/// How an agent signs in.
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentCredential {
    /// The console's OAuth sign-in.
    Oauth,
    EnrollmentSecret,
    /// CI or a cluster.
    WorkloadIdentity,
}

/// The person whose agent it is.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProfilePerson {
    /// The user's public id; null once they are no longer a member of the workspace.
    #[schema(required = true)]
    pub user_id: Option<String>,
    #[schema(required = true)]
    pub email: Option<String>,
}

type Stamp = Option<OffsetDateTime>;

/// What the client said on MCP `initialize`.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProfileMcp {
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub title: Option<String>,
    #[schema(required = true)]
    pub version: Option<String>,
    #[schema(required = true)]
    pub website: Option<String>,
    #[schema(required = true)]
    pub protocol_version: Option<String>,
    pub capabilities: Vec<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub at: Stamp,
    #[schema(required = true)]
    pub user_agent: Option<String>,
    #[schema(required = true)]
    pub ip: Option<String>,
}

/// The client as it registered itself (RFC 7591), and where it sends the person back after
/// sign-in.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProfileRegistration {
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub uri: Option<String>,
    #[schema(required = true)]
    pub software_id: Option<String>,
    #[schema(required = true)]
    pub software_version: Option<String>,
    /// `this computer` (a loopback address), an app's scheme (`cursor`) or a host (`claude.ai`).
    #[schema(required = true)]
    pub returns_to: Option<String>,
}

/// The person's browser when they approved the client.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProfileConnected {
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub at: Stamp,
    #[schema(required = true)]
    pub timezone: Option<String>,
    #[schema(required = true)]
    pub location: Option<String>,
    #[schema(required = true)]
    pub user_agent: Option<String>,
    #[schema(required = true)]
    pub ip: Option<String>,
}

/// Set while the agent is blocked. `until` is when the block ends, `null` when it lasts until
/// someone unblocks it.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProfileBlock {
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub until: Stamp,
}

/// Its use of the gateway.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProfileUsage {
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub first_seen_at: Stamp,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub last_seen_at: Stamp,
    pub calls: i64,
    #[schema(required = true)]
    pub last_ip: Option<String>,
    #[schema(required = true)]
    pub last_user_agent: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AgentProfile {
    pub agent_id: Uuid,
    pub agent_name: String,
    pub r#type: AgentType,
    pub credential: AgentCredential,
    #[schema(required = true)]
    pub person: Option<ProfilePerson>,
    /// The product it runs in, as best known.
    #[schema(required = true)]
    pub product: Option<String>,
    /// The kit logo for the product (`@locksmith-hq/ui/agent-logo`).
    #[schema(required = true)]
    pub logo: Option<String>,
    #[schema(required = true)]
    pub mcp: Option<ProfileMcp>,
    #[schema(required = true)]
    pub registration: Option<ProfileRegistration>,
    #[schema(required = true)]
    pub connected: Option<ProfileConnected>,
    #[schema(required = true)]
    pub block: Option<ProfileBlock>,
    pub usage: ProfileUsage,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AgentProfileList {
    pub items: Vec<AgentProfile>,
    /// Whether addresses and User-Agents are shown to this reader (workspace owners and admins).
    pub network: bool,
    /// The `cursor` of the next page; absent on the last one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// Where a client sends the person back, in words: never the full address (it may carry a path
/// or a port).
pub fn returns_to(uri: Option<&str>) -> Option<String> {
    let u = url::Url::parse(uri?).ok()?;
    if !matches!(u.scheme(), "http" | "https") {
        return Some(u.scheme().to_owned());
    }
    let host = u.host_str()?;
    Some(if matches!(host, "localhost" | "127.0.0.1" | "[::1]") {
        "this computer".to_owned()
    } else {
        host.to_owned()
    })
}

fn stamp(r: &PgRow, column: &str) -> sql::Result<Stamp> {
    Ok(r.try_get::<Stamp, _>(column)?
        .map(|t| t.to_offset(time::UtcOffset::UTC)))
}

fn text(r: &PgRow, column: &str) -> sql::Result<Option<String>> {
    r.try_get(column)
}

/// A column of personal data: `None` unless the reader may see it.
fn private(r: &PgRow, column: &str, network: bool) -> sql::Result<Option<String>> {
    if network { text(r, column) } else { Ok(None) }
}

fn profile(
    r: &PgRow,
    network: bool,
    emails: &BTreeMap<Uuid, (Option<String>, Option<String>)>,
) -> sql::Result<AgentProfile> {
    let name: String = r.try_get("name")?;
    let person: Option<Uuid> = r.try_get("person")?;
    let mcp_name = text(r, "mcp_client_name")?;
    let registered = text(r, "oauth_client_name")?;
    let redirect = text(r, "oauth_redirect_uri")?;
    // An agent connected before profiles existed has no registration on record, but a person's
    // agent is named after its client ("Claude Code", "Cursor 2"), so its name stands in.
    let stand_in = registered
        .as_deref()
        .or_else(|| person.map(|_| name.as_str()));
    let found = client_product(mcp_name.as_deref(), stand_in);
    let mcp_at = stamp(r, "mcp_initialized_at")?;
    let connected_at = stamp(r, "connected_at")?;
    let credential = if r.try_get("oauth")? || person.is_some() {
        AgentCredential::Oauth
    } else if r.try_get("workload")? {
        AgentCredential::WorkloadIdentity
    } else {
        AgentCredential::EnrollmentSecret
    };
    Ok(AgentProfile {
        agent_id: r.try_get("id")?,
        r#type: if person.is_some() {
            AgentType::Person
        } else {
            AgentType::AgentIdentity
        },
        credential,
        person: person.map(|user_id| {
            let (public, email) = emails.get(&user_id).cloned().unwrap_or_default();
            ProfilePerson {
                user_id: public,
                email,
            }
        }),
        product: found.as_ref().map(|f| f.product.clone()),
        logo: found.and_then(|f| f.logo).map(str::to_owned),
        mcp: match mcp_at {
            None => None,
            Some(_) => Some(ProfileMcp {
                name: mcp_name,
                title: text(r, "mcp_client_title")?,
                version: text(r, "mcp_client_version")?,
                website: text(r, "mcp_client_website")?,
                protocol_version: text(r, "mcp_protocol_version")?,
                capabilities: r
                    .try_get::<Option<Vec<String>>, _>("mcp_capabilities")?
                    .unwrap_or_default(),
                at: mcp_at,
                user_agent: private(r, "mcp_user_agent", network)?,
                ip: private(r, "mcp_ip", network)?,
            }),
        },
        registration: if registered.is_some() || redirect.is_some() {
            Some(ProfileRegistration {
                returns_to: returns_to(redirect.as_deref()),
                name: registered,
                uri: text(r, "oauth_client_uri")?,
                software_id: text(r, "oauth_software_id")?,
                software_version: text(r, "oauth_software_version")?,
            })
        } else {
            None
        },
        connected: match connected_at {
            None => None,
            Some(_) => Some(ProfileConnected {
                at: connected_at,
                timezone: text(r, "connect_timezone")?,
                location: private(r, "connect_location", network)?,
                user_agent: private(r, "connect_user_agent", network)?,
                ip: private(r, "connect_ip", network)?,
            }),
        },
        block: if r.try_get("blocked")? {
            Some(ProfileBlock {
                until: stamp(r, "blocked_until")?,
            })
        } else {
            None
        },
        usage: ProfileUsage {
            first_seen_at: stamp(r, "first_seen_at")?,
            last_seen_at: stamp(r, "last_seen_at")?,
            calls: r.try_get::<Option<i64>, _>("calls")?.unwrap_or(0),
            last_ip: private(r, "last_ip", network)?,
            last_user_agent: private(r, "last_user_agent", network)?,
        },
        agent_name: name,
    })
}

#[utoipa::path(
    get,
    path = "/v1/agent-profiles",
    operation_id = "list_agent_profiles",
    tag = "agents",
    summary = "What is known about each agent",
    params(CursorParams),
    responses(
        (status = 200, description = "OK", body = AgentProfileList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(params): ApiQuery<CursorParams>,
) -> Result<Json<AgentProfileList>, ApiError> {
    let after = params.after()?;
    let network = org.has(Permission::AgentsView);
    let (items, next) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut rows = sql::query(
                    "SELECT a.id, a.name, \
                     p.connected_at, p.connect_timezone, p.connect_location, \
                     p.connect_user_agent, p.connect_ip, p.oauth_client_name, p.oauth_client_uri, \
                     p.oauth_software_id, p.oauth_software_version, p.oauth_redirect_uri, \
                     p.mcp_client_name, p.mcp_client_title, p.mcp_client_version, \
                     p.mcp_client_website, p.mcp_protocol_version, p.mcp_capabilities, \
                     p.mcp_user_agent, p.mcp_ip, p.mcp_initialized_at, p.first_seen_at, \
                     p.last_seen_at, p.calls, p.last_ip, p.last_user_agent, \
                     coalesce(a.blocked_until > now(), false) AS blocked, \
                     CASE WHEN isfinite(a.blocked_until) THEN a.blocked_until END AS blocked_until, \
                     a.owner_user_id AS person, \
                     EXISTS (SELECT 1 FROM agent_oauth_codes c WHERE c.agent_id = a.id) AS oauth, \
                     EXISTS (SELECT 1 FROM workload_identities w WHERE w.agent_id = a.id) AS workload \
                     FROM agents a \
                     LEFT JOIN agent_profiles p ON p.org_id = a.org_id AND p.agent_id = a.id \
                     WHERE ($2::uuid IS NULL OR a.id > $2) \
                     ORDER BY a.id LIMIT $1",
                )
                .bind(MAX_LISTED + 1)
                .bind(after)
                .fetch_all(&mut *c)
                .await?;
                let next = super::cut_page(&mut rows, MAX_LISTED)?;
                let mut people: Vec<Uuid> = Vec::new();
                for r in &rows {
                    people.extend(r.try_get::<Option<Uuid>, _>("person")?);
                }
                people.sort_unstable();
                people.dedup();
                // Only people who are members here: an address of someone who left stays unsaid.
                let mut emails = BTreeMap::new();
                if !people.is_empty() {
                    let found = sql::query(
                        "SELECT u.id, u.public_id, u.email FROM memberships m JOIN users u ON u.id = m.user_id \
                         WHERE u.id = ANY($1)",
                    )
                    .bind(&people)
                    .fetch_all(&mut *c)
                    .await?;
                    for u in &found {
                        emails.insert(
                            u.try_get("id")?,
                            (Some(u.try_get("public_id")?), u.try_get("email")?),
                        );
                    }
                }
                let items = rows
                    .iter()
                    .map(|r| profile(r, network, &emails))
                    .collect::<sql::Result<Vec<_>>>()?;
                Ok::<_, ApiError>((items, next))
            })
        })
        .await?;
    Ok(Json(AgentProfileList {
        items,
        network,
        next,
    }))
}

#[cfg(test)]
mod tests {
    use super::returns_to;

    #[test]
    fn where_a_client_returns_to_is_said_in_words() {
        let said = |uri| returns_to(Some(uri));
        for loopback in [
            "http://localhost:53124/callback",
            "http://127.0.0.1/cb",
            "http://[::1]:8080/",
        ] {
            assert_eq!(said(loopback).as_deref(), Some("this computer"));
        }
        assert_eq!(
            said("https://claude.ai/api/mcp/auth_callback").as_deref(),
            Some("claude.ai")
        );
        assert_eq!(
            said("cursor://anysphere.cursor-mcp/oauth/callback").as_deref(),
            Some("cursor")
        );
        assert_eq!(said("not a url"), None);
        assert_eq!(returns_to(None), None);
    }
}
