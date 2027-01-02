//! The org's MCP servers and who may use which of their tools (the MCP gateway access model).
//!
//! A server is an upstream MCP endpoint the org connected: from the catalog or a custom URL. Its credential is one
//! secret, sent by the gateway and never by an agent. The gateway learns a server's tools when an agent lists them
//! and reports them here (`/internal/v1/gateway/mcp-servers/{id}/decisions`); a person then reviews each tool's risk.
//! Access rules say which agents may call which tools: allow, allow after a person approves the call, or deny. No rule
//! means no access, for an org's owners and admins too.
//!
//! Who may change what:
//! * the workspace's owners and admins: everything;
//! * the server's stewards (members of its steward group, set by the paid build): turn it on or off, review its
//!   tools, and write its rules;
//! * a project's admins: rules for their project, up to the server's `project_grant_max`; a deny always;
//! * a member: deny or approve rules for an agent they connected (they can narrow their agent, never widen it), and
//!   remove such a rule they added themselves.
//!
//! Rules for a group are part of the Team plan; this build refuses them and enforces any that exist.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use ls_audit::{Code, Text, kind};
use ls_mcp_server::upstream::MAX_DESCRIPTION;
use serde::{Deserialize, Serialize};
use sqlx_postgres::PgConnection;
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{
    CreateErrors, DeleteErrors, InternalWriteErrors, ListErrors, ReadErrors, WriteErrors,
};
use super::{mcp_oauth, utc};
use crate::agent_rights;
use crate::app::AppState;
use crate::audit;
use crate::auth::{OrgBinding, ServiceOrgBinding};
use crate::authz::Permission;
use crate::db::sql::{self, PgRow, Row};
use crate::gateway_binding_spec as spec;
use crate::mcp_access::{
    self, DefaultEffect, Defaults, Effect, OnChange, Risk, Subject, TierDefaults, Tools,
};
use crate::mcp_catalog;
use crate::mcp_check;
use crate::policy;
use crate::problem::{ApiError, Kind};
use crate::project_access::{Access, ProjectAccessSource};

macro_rules! server_columns {
    () => {
        "id, slug, display_name, catalog_key, url, auth, secret_id, secret_version, header, template, \
         require_secret_grant, enabled, project_grant_max, steward_group_id, icon, check_outcome, checked_at, \
         disconnected_at, last_used_at, created_by, created_at, updated_at, default_user_read, default_user_write, default_user_destructive, \
         default_agent_identity_read, default_agent_identity_write, default_agent_identity_destructive, input_forms, input_links, \
         input_link_domains, dynamic_skills, on_description_change, on_schema_change, on_hints_change, \
         (SELECT coalesce(json_agg(json_build_object('subject_kind', e.subject_kind, \
                   'subject_id', coalesce(e.user_id, e.group_id, e.project_id, e.agent_id), \
                   'description', e.on_description, 'schema', e.on_schema, 'hints', e.on_hints) \
                 ORDER BY e.id), '[]')::text \
            FROM mcp_change_exceptions e \
           WHERE e.org_id = mcp_servers.org_id AND e.server_id = mcp_servers.id) AS change_exceptions"
    };
}

macro_rules! tool_columns {
    () => {
        "name, title, description, previous_description, read_only_hint, destructive_hint, risk, reviewed_by, \
         reviewed_at, first_seen, last_seen, changed_at, previous_read_only_hint, previous_destructive_hint, \
         hints_changed_at, schema_changed_at, input_schema::text AS input_schema, \
         previous_input_schema::text AS previous_input_schema"
    };
}

/// What [`stored_tool`] reads from `mcp_server_tools`: a change counts until a review newer than it.
macro_rules! stored_tool_columns {
    () => {
        "name, risk, \
         (changed_at IS NOT NULL AND (reviewed_at IS NULL OR reviewed_at < changed_at)) AS description_changed, \
         (schema_changed_at IS NOT NULL AND (reviewed_at IS NULL OR reviewed_at < schema_changed_at)) AS schema_changed, \
         (hints_changed_at IS NOT NULL AND (reviewed_at IS NULL OR reviewed_at < hints_changed_at)) AS hints_changed"
    };
}

macro_rules! rule_columns {
    () => {
        "id, server_id, subject_kind, user_id, group_id, project_id, agent_id, tools, risk_max, tool_names, \
         effect, guardrail, expires_at, reason, capped, created_by, created_at, request_id"
    };
}

mod access_map;
mod change_policy;
mod checks;
mod create;
mod credential;
mod decide;
mod gateway;
mod preview;
mod rule_shape;
mod rules;
mod tools;
mod update;

pub use access_map::*;
pub use change_policy::*;
pub use checks::*;
pub use create::*;
pub use credential::*;
pub use decide::*;
pub use gateway::*;
pub use preview::*;
pub use rule_shape::*;
pub use rules::*;
pub use tools::*;
pub use update::*;

/// Most servers an org may connect: the gateway reads them all on every refresh.
pub const MAX_SERVERS: i64 = 100;
/// Most rules one server may have.
pub const MAX_RULES: i64 = 500;
/// Most rules of access requests read beside them. They only open, and are read after every other rule, so one past
/// this is access that somebody misses and never a deny.
const MAX_REQUESTED: i64 = 2000;
/// Most tools the gateway may report for one server in one call, and keep.
pub const MAX_TOOLS: usize = 500;
/// Most tool names one rule may list.
const MAX_NAMED: usize = 200;

// ---------------------------------------------------------------------------------------------------------------
// Servers

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServerAuth {
    /// The server needs no credential.
    None,
    /// The gateway sends `header: template`, the template's `{secret}` replaced by the secret.
    SecretHeader,
    /// Each user signs in with OAuth and their agents use their own account (`/v1/mcp-servers/{id}/accounts`).
    Oauth,
}

impl ServerAuth {
    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::SecretHeader => "secret_header",
            Self::Oauth => "oauth",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [Self::None, Self::SecretHeader, Self::Oauth]
            .into_iter()
            .find(|a| a.as_str() == s)
    }
}

/// The most a project admin may give their own project on a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GrantMax {
    None,
    Read,
    Write,
    Destructive,
}

impl GrantMax {
    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Read => "read",
            Self::Write => "write",
            Self::Destructive => "destructive",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [Self::None, Self::Read, Self::Write, Self::Destructive]
            .into_iter()
            .find(|g| g.as_str() == s)
    }

    /// The highest tool risk under this ceiling.
    fn risk(self) -> Option<Risk> {
        match self {
            Self::None => None,
            Self::Read => Some(Risk::Read),
            Self::Write => Some(Risk::Write),
            Self::Destructive => Some(Risk::Destructive),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct McpServer {
    pub id: Uuid,
    /// Unique in the org; the gateway serves the server at `/mcp/upstream/{slug}`.
    pub slug: String,
    pub display_name: String,
    /// The catalog entry it came from; `null` for a custom server.
    #[schema(required = true)]
    pub catalog_key: Option<String>,
    pub url: String,
    pub auth: ServerAuth,
    /// The credential's secret. `null` with `secret_header` once the secret was deleted: the gateway then serves
    /// nothing until a person sets another.
    #[schema(required = true)]
    pub secret_id: Option<Uuid>,
    /// The version always sent; `null` for the secret's newest one.
    #[schema(required = true)]
    pub secret_version: Option<i32>,
    #[schema(required = true)]
    pub header: Option<String>,
    /// Holds `{secret}` once; never the secret.
    #[schema(required = true)]
    pub template: Option<String>,
    /// Moved from an old binding: an agent also needs a relay grant on the secret.
    pub require_secret_grant: bool,
    pub enabled: bool,
    pub project_grant_max: GrantMax,
    /// What agents get on a tool no exception covers, by kind of agent and tool risk. Exceptions (the server's rules)
    /// are absolute: changing a default never changes what an exception gives.
    pub default_access: Defaults,
    /// The group whose members run this server day to day (paid build).
    #[schema(required = true)]
    pub steward_group_id: Option<Uuid>,
    /// A custom server's logo: a PNG, JPEG or WebP data URL. `null` for a catalog server, whose logo the console
    /// knows by `catalog_key`, and for a custom server without one.
    #[schema(required = true)]
    pub icon: Option<String>,
    /// Whether the gateway can serve it now, from the last check and the server's settings.
    pub status: ServerStatus,
    /// When the gateway last checked it (Connect, Check now, the daily re-check, an agent listing its tools, or
    /// agents' calls that worked again or kept failing).
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub checked_at: Option<OffsetDateTime>,
    /// What the last check found wrong, in words for the console; `null` when it worked or never ran.
    #[schema(required = true)]
    pub check_problem: Option<String>,
    /// When the server became disconnected: agents with access kept failing to reach it (at least 3 failed calls over
    /// at least a minute, at least half the calls). `null` while it works; a failed Check now alone never sets it.
    /// Owners and admins are told at that time.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub disconnected_at: Option<OffsetDateTime>,
    /// When an agent last called one of its tools or loaded one of its skills through the gateway, to the minute;
    /// `null` until the first use. Refused calls, tool lists and checks do not count.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub last_used_at: Option<OffsetDateTime>,
    /// The credential's settings (`secret_id`, `secret_version`, `header`, `template`) are left out: the caller is
    /// neither an owner, an admin nor one of the server's stewards, so they only see what the server offers.
    pub credential_hidden: bool,
    /// For a server whose users sign in with OAuth: whether the caller may use it and has an account there that
    /// works. `null` for every other server.
    #[schema(required = true)]
    pub my_sign_in: Option<mcp_oauth::McpMySignIn>,
    /// What the server may ask the agent's user mid-call (MCP 2026-07-28 elicitation), passed on by Smith MCP.
    pub user_input: UserInput,
    /// What happens to agents' calls when one of the server's tools changes.
    pub when_tool_changes: McpChangePolicy,
    #[schema(required = true)]
    pub created_by: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub updated_at: OffsetDateTime,
}

/// What a server may ask the agent's user through Smith MCP: forms, and links to the listed hosts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UserInput {
    /// Pass the server's forms on (a form asking for a credential is always refused).
    pub forms: bool,
    /// Pass the server's links on, to the hosts in `link_domains` only.
    pub links: bool,
    /// `example.com` or `*.example.com` (any name under it), lowercase, at most 50.
    #[schema(max_items = 50)]
    pub link_domains: Vec<String>,
    /// Serve the server's skills whose files have no digests to check (`dynamic`). Required like the others: the
    /// object replaces the stored one whole, so leaving it out never turns it off unnoticed.
    pub dynamic_skills: bool,
}

/// Most link hosts one server allows.
const MAX_LINK_DOMAINS: usize = 50;

/// `example.com` or `*.example.com`: lowercase DNS labels, at least two, no punycode (as the gateway checks them).
fn valid_link_domain(pattern: &str) -> bool {
    let wildcard = pattern.strip_prefix("*.");
    let host = wildcard.unwrap_or(pattern);
    // `*.github.io` or `*.co.uk` would allow any site anyone can register there: a wildcard needs a parent that is
    // not a public suffix (the Public Suffix List).
    if wildcard.is_some_and(|parent| psl::suffix_str(parent) == Some(parent)) {
        return false;
    }
    host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with("xn--")
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// The settings as stored: patterns trimmed, lowercased, deduplicated and checked; links need a host.
fn user_input(mut input: UserInput) -> Result<UserInput, ApiError> {
    let mut domains: Vec<String> = input
        .link_domains
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    domains.sort();
    domains.dedup();
    if domains.len() > MAX_LINK_DOMAINS {
        return Err(ApiError::validation(
            "`link_domains` holds at most 50 hosts",
        ));
    }
    if let Some(bad) = domains.iter().find(|d| !valid_link_domain(d)) {
        return Err(ApiError::validation(format!(
            "`{bad}` is not a host name like `example.com` or `*.example.com` (a `*.` needs a name under a public suffix such as `.com` or `.github.io`)"
        )));
    }
    if input.links && domains.is_empty() {
        return Err(ApiError::validation(
            "links need at least one host in `link_domains`",
        ));
    }
    input.link_domains = domains;
    Ok(input)
}

/// A server's status in Smith MCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServerStatus {
    /// The last check reached the server, signed in and listed its tools.
    Active,
    /// Turned off: the gateway serves nothing.
    Paused,
    /// Its credential's secret was deleted or cannot be opened: someone has to set one.
    NeedsSignIn,
    /// The last check could not reach the server, sign in or list its tools.
    Failing,
    /// Never checked yet (connected before checks were kept).
    NotChecked,
}

/// The status from the settings and the last check's outcome.
pub fn status_of(
    enabled: bool,
    auth: ServerAuth,
    secret_id: Option<Uuid>,
    outcome: Option<&str>,
) -> ServerStatus {
    if !enabled {
        return ServerStatus::Paused;
    }
    if auth == ServerAuth::SecretHeader && secret_id.is_none() {
        return ServerStatus::NeedsSignIn;
    }
    match outcome {
        None => ServerStatus::NotChecked,
        Some("ok") => ServerStatus::Active,
        Some(
            "secret_unavailable"
            | "secret_unusable"
            | "secret_too_short"
            | "upstream_unauthorized"
            | "upstream_oauth_required",
        ) => ServerStatus::NeedsSignIn,
        Some(_) => ServerStatus::Failing,
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct McpServerList {
    pub items: Vec<McpServer>,
}

/// Set or remove a custom server's logo.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpServerIcon {
    /// A base64 PNG, JPEG or WebP data URL of at most 64 KB; `null` removes it.
    #[schema(required = true)]
    pub icon: Option<String>,
}

fn server_from_row(r: &PgRow) -> Result<McpServer, ApiError> {
    let auth: String = r.try_get("auth")?;
    let auth = ServerAuth::parse(&auth).ok_or_else(|| ApiError::bare(Kind::Internal))?;
    let max: String = r.try_get("project_grant_max")?;
    let enabled: bool = r.try_get("enabled")?;
    let secret_id: Option<Uuid> = r.try_get("secret_id")?;
    let outcome: Option<String> = r.try_get("check_outcome")?;
    Ok(McpServer {
        id: r.try_get("id")?,
        slug: r.try_get("slug")?,
        display_name: r.try_get("display_name")?,
        catalog_key: r.try_get("catalog_key")?,
        url: r.try_get("url")?,
        auth,
        secret_id,
        secret_version: r.try_get("secret_version")?,
        header: r.try_get("header")?,
        template: r.try_get("template")?,
        require_secret_grant: r.try_get("require_secret_grant")?,
        enabled,
        project_grant_max: GrantMax::parse(&max).ok_or_else(|| ApiError::bare(Kind::Internal))?,
        default_access: defaults_from_row(r)?,
        steward_group_id: r.try_get("steward_group_id")?,
        icon: r.try_get("icon")?,
        status: status_of(enabled, auth, secret_id, outcome.as_deref()),
        checked_at: super::agents::optional_utc(r, "checked_at")?,
        check_problem: outcome
            .as_deref()
            .filter(|o| *o != "ok")
            .map(|o| check_failed(o).to_owned()),
        disconnected_at: super::agents::optional_utc(r, "disconnected_at")?,
        last_used_at: super::agents::optional_utc(r, "last_used_at")?,
        credential_hidden: false,
        my_sign_in: None,
        user_input: UserInput {
            forms: r.try_get("input_forms")?,
            links: r.try_get("input_links")?,
            link_domains: r.try_get("input_link_domains")?,
            dynamic_skills: r.try_get("dynamic_skills")?,
        },
        when_tool_changes: McpChangePolicy::from_row(r)?,
        created_by: r.try_get("created_by")?,
        created_at: utc(r, "created_at")?,
        updated_at: utc(r, "updated_at")?,
    })
}

/// The six default columns as the evaluator reads them.
fn defaults_from_row(r: &PgRow) -> Result<Defaults, ApiError> {
    let one = |col: &str| -> Result<DefaultEffect, ApiError> {
        let v: String = r.try_get(col)?;
        DefaultEffect::parse(&v).ok_or_else(|| ApiError::bare(Kind::Internal))
    };
    Ok(Defaults {
        user_agents: TierDefaults {
            read: one("default_user_read")?,
            write: one("default_user_write")?,
            destructive: one("default_user_destructive")?,
        },
        agent_identities: TierDefaults {
            read: one("default_agent_identity_read")?,
            write: one("default_agent_identity_write")?,
            destructive: one("default_agent_identity_destructive")?,
        },
    })
}

/// The defaults as the six columns, in the order the insert and update statements bind them.
fn default_columns(d: &Defaults) -> [&'static str; 6] {
    [
        d.user_agents.read.as_str(),
        d.user_agents.write.as_str(),
        d.user_agents.destructive.as_str(),
        d.agent_identities.read.as_str(),
        d.agent_identities.write.as_str(),
        d.agent_identities.destructive.as_str(),
    ]
}

fn defaults_use_approve(d: &Defaults) -> bool {
    default_columns(d).contains(&"approve")
}

/// A logo the console can show as an `<img>`: the same rule as a project's picture.
fn server_icon(icon: &str) -> Result<(), ApiError> {
    if super::me::is_avatar(icon) {
        Ok(())
    } else {
        Err(ApiError::validation(
            "`icon` must be a base64 PNG, JPEG or WebP data URL of at most 64 KB",
        ))
    }
}

fn display_name(s: &str) -> Result<(), ApiError> {
    if s.trim().is_empty() || s.chars().count() > 100 {
        return Err(ApiError::validation(
            "`display_name` must be 1 to 100 characters",
        ));
    }
    Ok(())
}

pub(crate) fn server_url(s: &str) -> Result<(), ApiError> {
    if s.len() > 2048 || spec::https_url(s).is_none() {
        return Err(ApiError::validation(
            "`url` must be an https URL with no credentials, query or fragment",
        ));
    }
    Ok(())
}

/// What the caller may do on one server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Power {
    /// No more than any member.
    Member,
    /// A member of the server's steward group, or a holder of `mcp.rules`.
    Steward,
    /// A workspace owner or admin, or the dev org with no person.
    Admin,
}

/// The power the caller's workspace permissions give on every server, before any steward group.
fn workspace_power(org: &OrgBinding) -> Power {
    if org.has(Permission::McpServers) {
        Power::Admin
    } else if org.has(Permission::McpRules) {
        Power::Steward
    } else {
        Power::Member
    }
}

/// The caller's power on a server whose steward group is `steward_group`.
pub async fn power(
    c: &mut PgConnection,
    org: &OrgBinding,
    steward_group: Option<Uuid>,
) -> Result<Power, ApiError> {
    let everywhere = workspace_power(org);
    if everywhere > Power::Member {
        return Ok(everywhere);
    }
    Ok(if in_group(c, org, steward_group).await? {
        Power::Steward
    } else {
        Power::Member
    })
}

async fn in_group(
    c: &mut PgConnection,
    org: &OrgBinding,
    group: Option<Uuid>,
) -> Result<bool, ApiError> {
    let (Some(user), Some(group)) = (org.user, group) else {
        return Ok(false);
    };
    let found: Option<i32> =
        sql::query_scalar("SELECT 1 FROM group_members WHERE group_id = $1 AND user_id = $2")
            .bind(group)
            .bind(user)
            .fetch_optional(c)
            .await?;
    Ok(found.is_some())
}

/// Whether the caller sets rules here only because they hold `mcp.rules`: not one who also manages servers, nor a
/// member of the server's steward group, whom an owner or admin chose for it. Such a caller gives nobody's tools to
/// themselves ([`reaches_caller`]).
async fn rules_by_permission_only(
    c: &mut PgConnection,
    org: &OrgBinding,
    steward_group: Option<Uuid>,
) -> Result<bool, ApiError> {
    Ok(workspace_power(org) == Power::Steward && !in_group(c, org, steward_group).await?)
}

/// Whether a rule for this subject would also decide for the caller: their own agents, a group or project they are
/// in, or agents they can sign in as.
async fn reaches_caller(
    c: &mut PgConnection,
    access: &Access,
    org: &OrgBinding,
    kind: SubjectKind,
    id: Option<Uuid>,
) -> Result<bool, ApiError> {
    let id = match (kind, id) {
        (SubjectKind::AgentIdentities, _) => {
            if org.has(Permission::AgentsManage) {
                return Ok(true);
            }
            return Ok(sql::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM agents WHERE owner_user_id IS NULL AND created_by = $1)",
            )
            .bind(org.user)
            .fetch_one(c)
            .await?);
        }
        (SubjectKind::Everyone | SubjectKind::UserAgents, _) | (_, None) => return Ok(true),
        (_, Some(id)) => id,
    };
    Ok(match kind {
        SubjectKind::Everyone | SubjectKind::UserAgents | SubjectKind::AgentIdentities => true,
        SubjectKind::User => org.user == Some(id),
        SubjectKind::Group => in_group(c, org, Some(id)).await?,
        SubjectKind::Project => access.reach(c).await?.opens(id),
        SubjectKind::Agent => match agent_rights::agent_people(c, id).await? {
            Some(p) => {
                agent_rights::owns(org, &p)
                    || (p.person.is_none() && org.has(Permission::AgentsManage))
            }
            None => true,
        },
    })
}

pub(super) fn not_for_yourself() -> ApiError {
    ApiError::new(
        Kind::PolicyDenied,
        "This would give tools to you or your own agents. Ask a workspace owner or admin.",
    )
}

/// The server as a caller with `power` sees it: a member does not see how its credential is set up.
fn as_seen_by(mut server: McpServer, power: Power) -> McpServer {
    if power == Power::Member {
        server.secret_id = None;
        server.secret_version = None;
        server.header = None;
        server.template = None;
        server.credential_hidden = true;
        // They name other users, groups and agents.
        server.when_tool_changes.exceptions.clear();
    }
    server
}

/// The groups of the signed-in user, to tell which servers they steward; empty with no user.
async fn my_groups(c: &mut PgConnection, org: &OrgBinding) -> Result<Vec<Uuid>, ApiError> {
    let Some(user) = org.user else {
        return Ok(Vec::new());
    };
    Ok(
        sql::query_scalar("SELECT group_id FROM group_members WHERE user_id = $1")
            .bind(user)
            .fetch_all(c)
            .await?,
    )
}

/// The server's row, locked for the change, or `404`.
pub async fn load_server(
    c: &mut PgConnection,
    server_id: Uuid,
    lock: bool,
) -> Result<McpServer, ApiError> {
    let sql_text = if lock {
        concat!(
            "SELECT ",
            server_columns!(),
            " FROM mcp_servers WHERE id = $1 FOR UPDATE"
        )
    } else {
        concat!(
            "SELECT ",
            server_columns!(),
            " FROM mcp_servers WHERE id = $1"
        )
    };
    let row = sql::query(sql_text)
        .bind(server_id)
        .fetch_optional(c)
        .await?
        .ok_or_else(ApiError::not_found)?;
    server_from_row(&row)
}

pub async fn record_server(
    c: &mut PgConnection,
    event: Code,
    org: &OrgBinding,
    server_id: Uuid,
) -> Result<(), ApiError> {
    let event = audit::mcp_server_changed(event, org.actor(), org.org_id, server_id);
    audit::append(c, org.org_id, &event).await?;
    Ok(())
}

#[utoipa::path(
    get,
    path = "/v1/mcp-catalog",
    operation_id = "list_mcp_catalog",
    tag = "mcp",
    summary = "MCP servers the console offers to connect",
    responses(
        (status = 200, description = "By name", body = mcp_catalog::McpCatalog),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn catalog(_org: OrgBinding) -> Json<mcp_catalog::McpCatalog> {
    Json(mcp_catalog::catalog())
}

#[utoipa::path(
    get,
    path = "/v1/mcp-servers",
    operation_id = "list_mcp_servers",
    tag = "mcp",
    summary = "List the org's MCP servers",
    responses(
        (status = 200, description = "By slug", body = McpServerList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<McpServerList>, ApiError> {
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows = sql::query(concat!(
                    "SELECT ",
                    server_columns!(),
                    " FROM mcp_servers ORDER BY slug LIMIT $1"
                ))
                .bind(MAX_SERVERS)
                .fetch_all(&mut *c)
                .await?;
                let everywhere = workspace_power(&org);
                let groups = if everywhere > Power::Member {
                    Vec::new()
                } else {
                    my_groups(c, &org).await?
                };
                let mut items = rows
                    .iter()
                    .map(|r| {
                        let s = server_from_row(r)?;
                        let power = if everywhere > Power::Member {
                            everywhere
                        } else if s.steward_group_id.is_some_and(|g| groups.contains(&g)) {
                            Power::Steward
                        } else {
                            Power::Member
                        };
                        Ok(as_seen_by(s, power))
                    })
                    .collect::<Result<Vec<_>, ApiError>>()?;
                mcp_oauth::mark_mine(c, &org, &mut items).await?;
                Ok::<_, ApiError>(items)
            })
        })
        .await?;
    Ok(Json(McpServerList { items }))
}

#[utoipa::path(
    get,
    path = "/v1/mcp-servers/{server_id}",
    operation_id = "get_mcp_server",
    tag = "mcp",
    summary = "One MCP server",
    params(("server_id" = String, Path, description = "Server id")),
    responses(
        (status = 200, description = "OK", body = McpServer),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_one(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
) -> Result<Json<McpServer>, ApiError> {
    let server = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut server = load_server(c, server_id, false).await?;
                mcp_oauth::mark_mine(c, &org, std::slice::from_mut(&mut server)).await?;
                let power = power(c, &org, server.steward_group_id).await?;
                Ok::<_, ApiError>(as_seen_by(server, power))
            })
        })
        .await?;
    Ok(Json(server))
}

/// A custom server's logo, shown beside its name. Owners and admins only; a catalog server's logo comes with the
/// console. Changing it records an `mcp.server_changed` audit event.
#[utoipa::path(
    put,
    path = "/v1/mcp-servers/{server_id}/icon",
    operation_id = "set_mcp_server_icon",
    tag = "mcp",
    summary = "Set or remove a custom MCP server's logo",
    params(("server_id" = String, Path, description = "Server id")),
    request_body = McpServerIcon,
    responses(
        (status = 200, description = "OK", body = McpServer),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn set_icon(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<McpServerIcon>,
) -> Result<Json<McpServer>, ApiError> {
    org.require(Permission::McpServers)?;
    if let Some(icon) = &input.icon {
        server_icon(icon)?;
    }
    let server = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let current = load_server(c, server_id, true).await?;
                if current.catalog_key.is_some() {
                    return Err(ApiError::validation(
                        "a catalog server's logo comes with the catalog",
                    ));
                }
                let row = sql::query(concat!(
                    "UPDATE mcp_servers SET icon = $2, updated_at = now() WHERE id = $1 RETURNING ",
                    server_columns!()
                ))
                .bind(server_id)
                .bind(input.icon)
                .fetch_one(&mut *c)
                .await?;
                record_server(c, kind::MCP_SERVER_CHANGED, &org, server_id).await?;
                server_from_row(&row)
            })
        })
        .await?;
    Ok(Json(server))
}

pub(crate) mod held;
