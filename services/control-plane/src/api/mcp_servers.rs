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

/// What a server does with agents' calls to a tool that changed since its review, until someone reviews it again. `hold`
/// makes a call the access rules allow wait for a person (hidden on a plan without per-call approvals); `run` decides
/// as if nothing changed. It holds the agents of owners and admins too, whose calls otherwise need no approval. A
/// changed skill always waits for a review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct McpChangePolicy {
    /// The tool's description changed.
    pub description: OnChange,
    /// Its input schema changed so that a call that worked may be refused: a parameter removed, now required, or with
    /// another type or fewer allowed values. A new parameter that need not be sent is no such change.
    pub schema: OnChange,
    /// The server changed, added or removed its read-only or destructive hint.
    pub hints: OnChange,
    /// Who gets something else, one entry per subject. The most specific one decides: agent, then user, then group and
    /// project, then the kind of agent; at one level a hold wins. Empty for a caller who does not run the server.
    pub exceptions: Vec<McpChangeException>,
}

/// What the agents of one subject get when a tool changes, in place of the server's own setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct McpChangeException {
    pub subject_kind: SubjectKind,
    #[schema(required = true)]
    pub subject_id: Option<Uuid>,
    pub description: OnChange,
    pub schema: OnChange,
    pub hints: OnChange,
}

/// The change settings as a client sends them: they replace the stored ones whole.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpChangePolicyBody {
    pub description: OnChange,
    pub schema: OnChange,
    pub hints: OnChange,
    #[schema(max_items = 50)]
    pub exceptions: Vec<McpChangeExceptionBody>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpChangeExceptionBody {
    /// Any kind but `everyone`, whose setting is the server's own.
    pub subject_kind: SubjectKind,
    /// Required for `user`, `group`, `project` and `agent`: the person, group, project or agent's id.
    pub subject_id: Option<String>,
    pub description: OnChange,
    pub schema: OnChange,
    pub hints: OnChange,
}

/// Most change exceptions one server has.
const MAX_CHANGE_EXCEPTIONS: usize = 50;

impl McpChangePolicyBody {
    /// The settings with each subject as a uuid of this org, checked.
    async fn resolve(
        self,
        c: &mut PgConnection,
        org_id: Uuid,
        current: &McpChangePolicy,
    ) -> Result<McpChangePolicy, ApiError> {
        let groups = crate::plans::read(c, org_id)
            .await?
            .has(ls_entitlements::Feature::Groups);
        if self.exceptions.len() > MAX_CHANGE_EXCEPTIONS {
            return Err(ApiError::validation(format!(
                "`exceptions` holds at most {MAX_CHANGE_EXCEPTIONS} entries"
            )));
        }
        let mut seen = BTreeSet::new();
        let mut exceptions = Vec::with_capacity(self.exceptions.len());
        for e in self.exceptions {
            if e.subject_kind == SubjectKind::Everyone {
                return Err(ApiError::validation(
                    "an exception is for some agents: everyone gets the server's own setting",
                ));
            }
            if e.subject_kind.takes_id() != e.subject_id.is_some() {
                return Err(ApiError::validation(
                    "`subject_id` is required for user, group, project and agent, and taken by no other kind",
                ));
            }
            let subject_id = subject_uuid(c, e.subject_kind, e.subject_id.as_deref()).await?;
            require_subject(c, e.subject_kind, subject_id).await?;
            // One kept from before the plan ended may stay.
            let kept = current
                .exceptions
                .iter()
                .any(|k| k.subject_kind == e.subject_kind && k.subject_id == subject_id);
            if e.subject_kind == SubjectKind::Group && !groups && !kept {
                return Err(plan_groups());
            }
            if !seen.insert((e.subject_kind.as_str(), subject_id)) {
                return Err(ApiError::validation(
                    "`exceptions` names the same subject twice",
                ));
            }
            exceptions.push(McpChangeException {
                subject_kind: e.subject_kind,
                subject_id,
                description: e.description,
                schema: e.schema,
                hints: e.hints,
            });
        }
        Ok(McpChangePolicy {
            description: self.description,
            schema: self.schema,
            hints: self.hints,
            exceptions,
        })
    }
}

impl McpChangePolicy {
    /// The settings as the evaluator reads them.
    fn eval(&self) -> Result<mcp_access::ChangePolicy, ApiError> {
        Ok(mcp_access::ChangePolicy {
            everyone: mcp_access::ChangeActions {
                description: self.description,
                schema: self.schema,
                hints: self.hints,
            },
            exceptions: self
                .exceptions
                .iter()
                .map(|e| {
                    Ok::<_, ApiError>((
                        subject_of(e.subject_kind, e.subject_id)?,
                        mcp_access::ChangeActions {
                            description: e.description,
                            schema: e.schema,
                            hints: e.hints,
                        },
                    ))
                })
                .collect::<Result<_, _>>()?,
        })
    }

    fn from_row(r: &PgRow) -> Result<Self, ApiError> {
        let one = |col: &str| -> Result<OnChange, ApiError> {
            let v: String = r.try_get(col)?;
            OnChange::parse(&v).ok_or_else(|| ApiError::bare(Kind::Internal))
        };
        let exceptions: String = r.try_get("change_exceptions")?;
        Ok(Self {
            description: one("on_description_change")?,
            schema: one("on_schema_change")?,
            hints: one("on_hints_change")?,
            exceptions: serde_json::from_str(&exceptions)
                .map_err(|_| ApiError::bare(Kind::Internal))?,
        })
    }
}

/// Replaces a server's change exceptions.
async fn save_change_exceptions(
    c: &mut PgConnection,
    org_id: Uuid,
    server_id: Uuid,
    exceptions: &[McpChangeException],
) -> Result<(), ApiError> {
    sql::query("DELETE FROM mcp_change_exceptions WHERE server_id = $1")
        .bind(server_id)
        .execute(&mut *c)
        .await?;
    for e in exceptions {
        let id_for = |kind: SubjectKind| e.subject_id.filter(|_| e.subject_kind == kind);
        sql::query(
            "INSERT INTO mcp_change_exceptions (org_id, server_id, subject_kind, user_id, group_id, project_id, \
               agent_id, on_description, on_schema, on_hints) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(org_id)
        .bind(server_id)
        .bind(e.subject_kind.as_str())
        .bind(id_for(SubjectKind::User))
        .bind(id_for(SubjectKind::Group))
        .bind(id_for(SubjectKind::Project))
        .bind(id_for(SubjectKind::Agent))
        .bind(e.description.as_str())
        .bind(e.schema.as_str())
        .bind(e.hints.as_str())
        .execute(&mut *c)
        .await?;
    }
    Ok(())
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

/// How the gateway signs in to a server.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ServerCredential {
    pub auth: ServerAuth,
    /// Required for `oauth`: the caller's finished sign-in to this address (`POST /v1/mcp-servers/oauth-flows`). It
    /// becomes their own account there.
    #[serde(default)]
    pub flow_id: Option<Uuid>,
    /// Required for `secret_header`; a secret that no gateway binding and no other server uses.
    pub secret_id: Option<Uuid>,
    /// Leave out to always use the secret's newest version.
    pub secret_version: Option<i32>,
    /// Defaults to the catalog entry's, or `Authorization`.
    pub header: Option<String>,
    /// Defaults to the catalog entry's, or `Bearer {secret}`.
    pub template: Option<String>,
}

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

/// Set or remove a custom server's logo.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpServerIcon {
    /// A base64 PNG, JPEG or WebP data URL of at most 64 KB; `null` removes it.
    #[schema(required = true)]
    pub icon: Option<String>,
}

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

/// A credential, checked, with the catalog's defaults filled in.
struct Credential {
    auth: ServerAuth,
    flow_id: Option<Uuid>,
    secret_id: Option<Uuid>,
    secret_version: Option<i32>,
    header: Option<String>,
    template: Option<String>,
}

fn credential(
    input: ServerCredential,
    entry: Option<&mcp_catalog::Entry>,
) -> Result<Credential, ApiError> {
    if (input.auth == ServerAuth::Oauth) != input.flow_id.is_some() {
        return Err(ApiError::validation(
            "`credential.flow_id` is required for `auth: oauth`, and only then",
        ));
    }
    match input.auth {
        ServerAuth::None | ServerAuth::Oauth => {
            if input.secret_id.is_some()
                || input.header.is_some()
                || input.template.is_some()
                || input.secret_version.is_some()
            {
                return Err(ApiError::validation(
                    "`credential` with `auth: none` or `auth: oauth` takes no secret, header or template",
                ));
            }
            Ok(Credential {
                auth: input.auth,
                flow_id: input.flow_id,
                secret_id: None,
                secret_version: None,
                header: None,
                template: None,
            })
        }
        ServerAuth::SecretHeader => {
            let secret_id = input.secret_id.ok_or_else(|| {
                ApiError::validation("`credential.secret_id` is required for `secret_header`")
            })?;
            let header = input
                .header
                .or_else(|| entry.and_then(|e| e.header.map(str::to_owned)))
                .unwrap_or_else(|| "Authorization".to_owned());
            let template = input
                .template
                .or_else(|| entry.and_then(|e| e.template.map(str::to_owned)))
                .unwrap_or_else(|| "Bearer {secret}".to_owned());
            spec::header("credential.header", &header)?;
            spec::template("credential.template", &template)?;
            if input.secret_version.is_some_and(|v| v < 1) {
                return Err(ApiError::validation(
                    "`credential.secret_version` must be at least 1",
                ));
            }
            Ok(Credential {
                auth: ServerAuth::SecretHeader,
                flow_id: None,
                secret_id: Some(secret_id),
                secret_version: input.secret_version,
                header: Some(header),
                template: Some(template),
            })
        }
    }
}

/// One purpose per secret: a server's secret is the org's, and no gateway binding and no other server uses it.
async fn require_free_secret(
    c: &mut PgConnection,
    secret_id: Uuid,
    server_id: Option<Uuid>,
) -> Result<(), ApiError> {
    let found: Option<i32> = sql::query_scalar("SELECT 1 FROM secrets WHERE id = $1")
        .bind(secret_id)
        .fetch_optional(&mut *c)
        .await?;
    if found.is_none() {
        return Err(ApiError::validation(
            "`credential.secret_id` is not a secret of this org",
        ));
    }
    // Any binding whose spec names the secret: its main secret, or one it combines (a username or client id kept
    // as a secret). A uuid's text is unique, and the spec keeps it in lowercase, as `Uuid` prints it.
    let bound: Option<i32> = sql::query_scalar(
        "SELECT 1 FROM gateway_binding_defs WHERE strpos(lower(spec::text), $1) > 0 LIMIT 1",
    )
    .bind(secret_id.to_string())
    .fetch_optional(&mut *c)
    .await?;
    if bound.is_some() {
        return Err(ApiError::conflict(
            "the secret has a gateway binding: a server's secret is used for nothing else",
        ));
    }
    let other: Option<i32> = sql::query_scalar(
        "SELECT 1 FROM mcp_servers WHERE secret_id = $1 AND id IS DISTINCT FROM $2",
    )
    .bind(secret_id)
    .bind(server_id)
    .fetch_optional(&mut *c)
    .await?;
    if other.is_some() {
        return Err(ApiError::conflict(
            "the secret is another server's credential",
        ));
    }
    Ok(())
}

/// Whether a secret is an MCP server's credential: such a secret gets no gateway binding (no relay, no pin).
pub(crate) async fn is_server_secret(
    c: &mut PgConnection,
    secret_id: Uuid,
) -> Result<bool, ApiError> {
    let found: Option<i32> = sql::query_scalar("SELECT 1 FROM mcp_servers WHERE secret_id = $1")
        .bind(secret_id)
        .fetch_optional(c)
        .await?;
    Ok(found.is_some())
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
    super::validate_visible("display_name", &input.display_name)?;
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

/// Keeps why a check failed on its row, and records the try in the audit log: the gateway may have sent the
/// credential to the server.
pub(crate) async fn note_check(
    state: &AppState,
    org: &OrgBinding,
    check_id: Uuid,
    secret_id: Option<Uuid>,
    outcome: &str,
) -> Result<(), ApiError> {
    let outcome = outcome.to_owned();
    let org = *org;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                sql::query("UPDATE mcp_server_checks SET outcome = $2 WHERE id = $1")
                    .bind(check_id)
                    .bind(&outcome)
                    .execute(&mut *c)
                    .await?;
                let reason = Text::parse(&outcome).map_err(|_| ApiError::bare(Kind::Internal))?;
                let event = audit::mcp_server_checked(
                    org.actor(),
                    org.org_id,
                    secret_id,
                    None,
                    Some(reason),
                );
                audit::append(c, org.org_id, &event).await?;
                Ok::<_, ApiError>(())
            })
        })
        .await
}

/// What a failed check tells the person connecting, by the gateway's reason.
pub(crate) fn check_failed(reason: &str) -> &'static str {
    match reason {
        "upstream_unreachable" => {
            "Locksmith could not reach the server at that address: check the URL"
        }
        "upstream_timeout" => "the server took too long to answer: try again",
        "upstream_unavailable" => {
            "the server answered with an error status (HTTP 499 or above): it may be down, try again later"
        }
        "upstream_error" => "the server answered with an error: check the URL and try again",
        "upstream_unsupported" => "that address does not answer as an MCP server",
        "upstream_unauthorized" => {
            "the server refused the credential: check that the key is right and has not expired"
        }
        "upstream_oauth_required" => {
            "the server signs its users in with OAuth: sign in to it instead of sending a key"
        }
        "sign_in_needed" => "your sign-in to the server ended or was refused: sign in again",
        "sign_in_unavailable" => {
            "Locksmith could not use your sign-in to the server this time: try again"
        }
        "denied_address" => "that address is private or internal, and Locksmith may not reach it",
        "secret_too_short" => {
            "the credential's secret is too short: Locksmith uses values of at least 8 characters"
        }
        "secret_unavailable" | "secret_unusable" => {
            "Locksmith could not use the credential's secret: check its value"
        }
        "spec" => "that URL or credential cannot be used by Locksmith",
        _ => "Locksmith could not connect to the server",
    }
}

/// The tools a check listed, as the gateway reports them when an agent lists them. A tool the store would refuse
/// is left out (the gateway already checks them); at most [`MAX_TOOLS`].
pub(crate) fn seen_tools(tools: Vec<mcp_check::CheckedTool>) -> Vec<SeenTool> {
    tools
        .into_iter()
        .map(|t| SeenTool {
            name: t.name,
            title: t.title,
            description_sha256: t.description_sha256,
            description: t.description,
            read_only_hint: t.read_only_hint,
            destructive_hint: t.destructive_hint,
            input_schema: t.input_schema,
        })
        .filter(seen_tool_ok)
        .take(MAX_TOOLS)
        .collect()
}

/// Longest input schema the gateway sends, in bytes.
const MAX_INPUT_SCHEMA: usize = 20_000;

fn seen_tool_ok(t: &SeenTool) -> bool {
    let hash_ok = t.description_sha256.as_deref().is_none_or(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    let schema_ok = t.input_schema.as_ref().is_none_or(|s| {
        // Postgres keeps no NUL in JSON; the gateway sends the digest of a schema that has one.
        let text = s.to_string();
        s.is_object() && text.len() <= MAX_INPUT_SCHEMA && !text.contains("\\u0000")
    });
    tool_name_ok(&t.name)
        && hash_ok
        && schema_ok
        && t.title.as_ref().is_none_or(|s| s.chars().count() <= 200)
        && t.description.as_ref().is_none_or(|s| {
            s.chars().count() <= MAX_DESCRIPTION && !s.chars().any(char::is_control)
        })
}

/// A reason the store keeps: the gateway's fixed slugs, anything else as `internal`.
pub(crate) fn outcome_slug(reason: &str) -> String {
    let ok = !reason.is_empty()
        && reason.len() <= 40
        && reason.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    if ok { reason } else { "internal" }.to_owned()
}

/// Has the gateway check a saved server now (Check now and the daily re-check) and keeps the answer on the server:
/// its status, and the tools it listed. A server whose secret was deleted is not tried. If the server's settings
/// changed while the check ran, the answer is dropped: it described the old settings. A gateway that does not
/// answer changes nothing and is an error.
///
/// A server whose users sign in with OAuth is checked with the default account of `user`, else with no credential:
/// asking for a sign-in is then the answer of a server that works. One user's account that ended is theirs to sign in
/// to again, never the server's failure.
pub async fn check_saved(
    db: &crate::db::Database,
    checker: &dyn mcp_check::McpCheck,
    org_id: Uuid,
    server_id: Uuid,
    user: Option<Uuid>,
    actor: ls_audit::Actor,
) -> Result<McpServer, ApiError> {
    match check_once(db, checker, org_id, server_id, user, true, actor).await? {
        Some(server) => Ok(server),
        // The account did not work, which says nothing about the server: ask it with no credential.
        None => check_once(db, checker, org_id, server_id, user, false, actor)
            .await?
            .ok_or_else(|| ApiError::bare(Kind::Internal)),
    }
}

/// Keeps how one check ended, on its row and in the audit log: the gateway may have sent a credential.
async fn check_ended(
    c: &mut PgConnection,
    actor: ls_audit::Actor,
    org_id: Uuid,
    server_id: Uuid,
    secret_id: Option<Uuid>,
    check_id: Uuid,
    outcome: &str,
) -> Result<(), ApiError> {
    sql::query("UPDATE mcp_server_checks SET outcome = $2 WHERE id = $1")
        .bind(check_id)
        .bind(outcome)
        .execute(&mut *c)
        .await?;
    let reason = if outcome == "ok" {
        None
    } else {
        Some(Text::parse(outcome).map_err(|_| ApiError::bare(Kind::Internal))?)
    };
    let event = audit::mcp_server_checked(actor, org_id, secret_id, Some(server_id), reason);
    audit::append(c, org_id, &event).await?;
    Ok(())
}

/// One check of [`check_saved`], with the account of `user` only if `use_account`. `None`: that account's sign-in did
/// not work, and the server's status is as it was.
async fn check_once(
    db: &crate::db::Database,
    checker: &dyn mcp_check::McpCheck,
    org_id: Uuid,
    server_id: Uuid,
    user: Option<Uuid>,
    use_account: bool,
    actor: ls_audit::Actor,
) -> Result<Option<McpServer>, ApiError> {
    let started = db
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let s = load_server(c, server_id, false).await?;
                if s.auth == ServerAuth::SecretHeader && s.secret_id.is_none() {
                    return Ok::<_, ApiError>((s.updated_at, None, None, false, false));
                }
                let oauth = s.auth == ServerAuth::Oauth;
                let account = if oauth && use_account {
                    mcp_oauth::check_account(c, server_id, user).await?
                } else {
                    None
                };
                let auth = if oauth && account.is_none() {
                    ServerAuth::None
                } else {
                    s.auth
                };
                let id: Uuid = sql::query_scalar(
                    "INSERT INTO mcp_server_checks (org_id, url, auth, secret_id, secret_version, header, \
                     template, created_by, oauth_credential_id, oauth_account_id) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id",
                )
                .bind(org_id)
                .bind(&s.url)
                .bind(auth.as_str())
                .bind(s.secret_id)
                .bind(s.secret_version)
                .bind(&s.header)
                .bind(&s.template)
                .bind(user)
                .bind(account.map(|(_, credential)| credential))
                .bind(account.map(|(id, _)| id))
                .fetch_one(&mut *c)
                .await?;
                Ok((s.updated_at, Some(id), s.secret_id, oauth, account.is_some()))
            })
        })
        .await?;
    let (seen_at, check_id, secret_id, oauth, with_account) = started;
    let (outcome, tools) = match check_id {
        None => ("secret_unavailable".to_owned(), Vec::new()),
        Some(check_id) => match checker.run(org_id, check_id).await {
            Ok(mcp_check::Outcome::Tools(tools)) => ("ok".to_owned(), seen_tools(tools)),
            Ok(mcp_check::Outcome::Failed(reason))
                if oauth
                    && matches!(
                        reason.as_str(),
                        "upstream_oauth_required" | "upstream_unauthorized"
                    ) =>
            {
                ("ok".to_owned(), Vec::new())
            }
            Ok(mcp_check::Outcome::Failed(reason))
                if with_account
                    && matches!(reason.as_str(), "sign_in_needed" | "sign_in_unavailable") =>
            {
                db.with_org(org_id, move |c| {
                    Box::pin(async move {
                        check_ended(c, actor, org_id, server_id, secret_id, check_id, &reason).await
                    })
                })
                .await?;
                return Ok(None);
            }
            Ok(mcp_check::Outcome::Failed(reason)) => (outcome_slug(&reason), Vec::new()),
            Err(e) => {
                tracing::warn!(check_id = %check_id, reason = e.reason(), "mcp server re-check failed");
                db.with_org(org_id, move |c| {
                    Box::pin(async move {
                        let ended = "gateway_unavailable";
                        check_ended(c, actor, org_id, server_id, secret_id, check_id, ended).await
                    })
                })
                .await?;
                return Err(ApiError::new(
                    Kind::Unavailable,
                    "Locksmith did not answer, so the server could not be checked: try again",
                ));
            }
        },
    };
    db.with_org(org_id, move |c| {
        Box::pin(async move {
            if let Some(check_id) = check_id {
                check_ended(c, actor, org_id, server_id, secret_id, check_id, &outcome).await?;
            }
            let current = load_server(c, server_id, true).await?;
            if current.updated_at != seen_at {
                return Ok(Some(current));
            }
            if !tools.is_empty() {
                record_tools(c, org_id, server_id, tools).await?;
            }
            // A working check ends a disconnect (the trigger of migration 0095); a failed one only shows its reason.
            let row = sql::query(concat!(
                "UPDATE mcp_servers SET check_outcome = $2, checked_at = now() WHERE id = $1 RETURNING ",
                server_columns!()
            ))
            .bind(server_id)
            .bind(&outcome)
            .fetch_one(&mut *c)
            .await?;
            let server = server_from_row(&row)?;
            audit::mcp_server_link_changed(
                c,
                actor,
                org_id,
                server_id,
                current.disconnected_at,
                server.disconnected_at,
            )
            .await?;
            Ok(Some(server))
        })
    })
    .await
}

/// Owners, admins and the server's stewards have the gateway check the server now: it reaches the server, signs in
/// and lists its tools. The answer becomes the server's status.
#[utoipa::path(
    post,
    path = "/v1/mcp-servers/{server_id}/connection-check",
    operation_id = "check_mcp_server_connection",
    tag = "mcp",
    summary = "Check an MCP server's connection now",
    params(("server_id" = String, Path, description = "Server id")),
    responses(
        (status = 200, description = "The server with its new status", body = McpServer),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn check_connection(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
) -> Result<Json<McpServer>, ApiError> {
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let server = load_server(c, server_id, false).await?;
                if power(c, &org, server.steward_group_id).await? == Power::Member {
                    return Err(org.refused(Permission::McpRules, ApiError::forbidden()));
                }
                Ok(())
            })
        })
        .await?;
    let checker = state.mcp_check().cloned().ok_or_else(|| {
        ApiError::new(
            Kind::Unavailable,
            "checking an MCP server needs the gateway, and none is set up (LOCKSMITH_GATEWAY_URL)",
        )
    })?;
    let server = check_saved(
        state.db(),
        checker.as_ref(),
        org.org_id,
        server_id,
        org.user,
        org.actor(),
    )
    .await?;
    Ok(Json(server))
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
                super::validate_rename(
                    &current.display_name,
                    input.display_name.as_deref().map(str::trim),
                    |n| super::validate_visible("display_name", n),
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

fn risk_of(r: &PgRow, column: &str) -> Result<Risk, ApiError> {
    let s: String = r.try_get(column)?;
    Risk::parse(&s).ok_or_else(|| ApiError::bare(Kind::Internal))
}

macro_rules! tool_columns {
    () => {
        "name, title, description, previous_description, read_only_hint, destructive_hint, risk, reviewed_by, \
         reviewed_at, first_seen, last_seen, changed_at, previous_read_only_hint, previous_destructive_hint, \
         hints_changed_at, schema_changed_at, input_schema::text AS input_schema, \
         previous_input_schema::text AS previous_input_schema"
    };
}

fn json(text: &str) -> Result<serde_json::Value, ApiError> {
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

// ---------------------------------------------------------------------------------------------------------------
// Rules

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    /// Every agent of the org.
    Everyone,
    /// Every agent a person connected.
    UserAgents,
    /// Every agent no person connected.
    AgentIdentities,
    /// The agents one person connected.
    User,
    /// The agents of a group's members (Team plan).
    Group,
    /// The agents that work in a project.
    Project,
    /// One agent.
    Agent,
}

impl SubjectKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Everyone => "everyone",
            Self::UserAgents => "user_agents",
            Self::AgentIdentities => "agent_identities",
            Self::User => "user",
            Self::Group => "group",
            Self::Project => "project",
            Self::Agent => "agent",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [
            Self::Everyone,
            Self::UserAgents,
            Self::AgentIdentities,
            Self::User,
            Self::Group,
            Self::Project,
            Self::Agent,
        ]
        .into_iter()
        .find(|k| k.as_str() == s)
    }

    fn takes_id(self) -> bool {
        matches!(self, Self::User | Self::Group | Self::Project | Self::Agent)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ToolsKind {
    /// Every tool, new ones included.
    All,
    /// Every reviewed tool up to `risk_max`.
    Risk,
    /// The tools in `tool_names`.
    Named,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleRisk {
    Read,
    Write,
    Destructive,
}

impl RuleRisk {
    /// As the tables store it.
    pub(super) fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "read" => Self::Read,
            "write" => Self::Write,
            "destructive" => Self::Destructive,
            _ => return None,
        })
    }

    pub(super) fn as_str(self) -> &'static str {
        self.risk().as_str()
    }

    fn risk(self) -> Risk {
        match self {
            Self::Read => Risk::Read,
            Self::Write => Risk::Write,
            Self::Destructive => Risk::Destructive,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleEffect {
    Allow,
    /// Allowed once a person approves the call.
    Approve,
    Deny,
}

impl RuleEffect {
    fn effect(self) -> Effect {
        match self {
            Self::Allow => Effect::Allow,
            Self::Approve => Effect::Approve,
            Self::Deny => Effect::Deny,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct McpRule {
    pub id: Uuid,
    pub server_id: Uuid,
    pub subject_kind: SubjectKind,
    /// The person, group, project or agent; `null` for the kinds that name none.
    #[schema(required = true)]
    pub subject_id: Option<Uuid>,
    pub tools: ToolsKind,
    #[schema(required = true)]
    pub risk_max: Option<RuleRisk>,
    pub tool_names: Vec<String>,
    pub effect: RuleEffect,
    /// A deny that wins over every other rule. A deny that is not one is an exception like any other: a more specific
    /// allow carves tools out of it.
    pub guardrail: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub expires_at: Option<OffsetDateTime>,
    #[schema(required = true)]
    pub reason: Option<String>,
    #[schema(required = true)]
    pub created_by: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    /// The access request that gave it. Such a rule is read last: it opens what no other rule and no default decided,
    /// for its agent or user alone.
    #[schema(required = true)]
    pub request_id: Option<Uuid>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct McpRuleList {
    pub items: Vec<McpRule>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewMcpRule {
    pub subject_kind: SubjectKind,
    /// Required for `user`, `group`, `project` and `agent`.
    pub subject_id: Option<Uuid>,
    pub tools: ToolsKind,
    /// Required for `tools: risk`.
    pub risk_max: Option<RuleRisk>,
    /// Required for `tools: named`: 1 to 200 tool names.
    pub tool_names: Option<Vec<String>>,
    pub effect: RuleEffect,
    /// For a `deny` only, and `true` when left out: the deny wins over every other rule. `false` makes it an exception
    /// like any other, so a more specific allow can carve a tool out of it; only owners, admins and the server's
    /// stewards write such a deny.
    pub guardrail: Option<bool>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    pub reason: Option<String>,
}

/// A rule as a client sends it: [`NewMcpRule`] with `subject_id` as text, since a person is named by public id.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewMcpRuleBody {
    pub subject_kind: SubjectKind,
    /// Required for `user`, `group`, `project` and `agent`: the person, group, project or agent's id.
    pub subject_id: Option<String>,
    pub tools: ToolsKind,
    /// Required for `tools: risk`.
    pub risk_max: Option<RuleRisk>,
    /// Required for `tools: named`: 1 to 200 tool names.
    pub tool_names: Option<Vec<String>>,
    pub effect: RuleEffect,
    /// For a `deny` only, and `true` when left out: the deny wins over every other rule. `false` makes it an exception
    /// like any other, so a more specific allow can carve a tool out of it; only owners, admins and the server's
    /// stewards write such a deny.
    pub guardrail: Option<bool>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    pub reason: Option<String>,
}

/// A subject's id as a uuid. A person comes by public id (`usr_…`); the other kinds arrive as uuids, since the
/// public-id layer swapped them on the way in.
async fn subject_uuid(
    c: &mut PgConnection,
    kind: SubjectKind,
    id: Option<&str>,
) -> Result<Option<Uuid>, ApiError> {
    const BAD: &str = "`subject_id` is not a user, group, project or agent of this org";
    Ok(match id {
        None => None,
        Some(s) => Some(match Uuid::parse_str(s) {
            Ok(id) => id,
            Err(_) if kind == SubjectKind::User => {
                crate::public_id::Kind::User
                    .resolve_input(c, s, BAD)
                    .await?
            }
            Err(_) => return Err(ApiError::validation(BAD)),
        }),
    })
}

impl NewMcpRuleBody {
    /// The rule with its subject as a uuid.
    pub async fn resolve(self, c: &mut PgConnection) -> Result<NewMcpRule, ApiError> {
        let subject_id = subject_uuid(c, self.subject_kind, self.subject_id.as_deref()).await?;
        Ok(NewMcpRule {
            subject_kind: self.subject_kind,
            subject_id,
            tools: self.tools,
            risk_max: self.risk_max,
            tool_names: self.tool_names,
            effect: self.effect,
            guardrail: self.guardrail,
            expires_at: self.expires_at,
            reason: self.reason,
        })
    }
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

fn stored_tool(r: &PgRow) -> Result<mcp_access::StoredTool, ApiError> {
    Ok(mcp_access::StoredTool {
        name: r.try_get("name")?,
        risk: risk_of(r, "risk")?,
        changes: mcp_access::Changes {
            description: r.try_get("description_changed")?,
            schema: r.try_get("schema_changed")?,
            hints: r.try_get("hints_changed")?,
        },
    })
}

macro_rules! rule_columns {
    () => {
        "id, server_id, subject_kind, user_id, group_id, project_id, agent_id, tools, risk_max, tool_names, \
         effect, guardrail, expires_at, reason, capped, created_by, created_at, request_id"
    };
}

fn rule_from_row(r: &PgRow) -> Result<McpRule, ApiError> {
    let internal = || ApiError::bare(Kind::Internal);
    let subject: String = r.try_get("subject_kind")?;
    let subject_kind = SubjectKind::parse(&subject).ok_or_else(internal)?;
    let subject_id: Option<Uuid> = match subject_kind {
        SubjectKind::User => r.try_get("user_id")?,
        SubjectKind::Group => r.try_get("group_id")?,
        SubjectKind::Project => r.try_get("project_id")?,
        SubjectKind::Agent => r.try_get("agent_id")?,
        _ => None,
    };
    let tools: String = r.try_get("tools")?;
    let risk_max: Option<String> = r.try_get("risk_max")?;
    let effect: String = r.try_get("effect")?;
    Ok(McpRule {
        id: r.try_get("id")?,
        server_id: r.try_get("server_id")?,
        subject_kind,
        subject_id,
        tools: match tools.as_str() {
            "all" => ToolsKind::All,
            "risk" => ToolsKind::Risk,
            "named" => ToolsKind::Named,
            _ => return Err(internal()),
        },
        risk_max: match risk_max.as_deref() {
            None => None,
            Some("read") => Some(RuleRisk::Read),
            Some("write") => Some(RuleRisk::Write),
            Some("destructive") => Some(RuleRisk::Destructive),
            Some(_) => return Err(internal()),
        },
        tool_names: r
            .try_get::<Option<Vec<String>>, _>("tool_names")?
            .unwrap_or_default(),
        effect: match effect.as_str() {
            "allow" => RuleEffect::Allow,
            "approve" => RuleEffect::Approve,
            "deny" => RuleEffect::Deny,
            _ => return Err(internal()),
        },
        guardrail: r.try_get("guardrail")?,
        expires_at: r.try_get("expires_at")?,
        // Stored as `''` when none was given (the column is `NOT NULL`).
        reason: r
            .try_get::<Option<String>, _>("reason")?
            .filter(|s| !s.is_empty()),
        created_by: r.try_get("created_by")?,
        created_at: utc(r, "created_at")?,
        request_id: r.try_get("request_id")?,
    })
}

/// A stored rule as the evaluator reads it. `ceiling` is the server's project ceiling now; a rule a project admin
/// wrote is held to it.
fn eval_rule(r: &PgRow, ceiling: GrantMax) -> Result<mcp_access::Rule, ApiError> {
    let rule = rule_from_row(r)?;
    let capped: bool = r.try_get("capped")?;
    // A ceiling of none leaves the rule only its denies: `Unreviewed` covers no reviewed tool.
    eval_of(
        &rule,
        capped.then(|| ceiling.risk().unwrap_or(Risk::Unreviewed)),
    )
}

/// A stored subject as the evaluator reads it.
fn subject_of(kind: SubjectKind, id: Option<Uuid>) -> Result<Subject, ApiError> {
    let id = || id.ok_or_else(|| ApiError::bare(Kind::Internal));
    Ok(match kind {
        SubjectKind::Everyone => Subject::Everyone,
        SubjectKind::UserAgents => Subject::UserAgents,
        SubjectKind::AgentIdentities => Subject::AgentIdentities,
        SubjectKind::User => Subject::User(id()?),
        SubjectKind::Group => Subject::Group(id()?),
        SubjectKind::Project => Subject::Project(id()?),
        SubjectKind::Agent => Subject::Agent(id()?),
    })
}

/// A rule as the evaluator reads it, with the cap [`eval_rule`] worked out.
fn eval_of(rule: &McpRule, cap: Option<Risk>) -> Result<mcp_access::Rule, ApiError> {
    let subject = subject_of(rule.subject_kind, rule.subject_id)?;
    let tools = match rule.tools {
        ToolsKind::All => Tools::All,
        ToolsKind::Risk => Tools::UpTo(
            rule.risk_max
                .ok_or_else(|| ApiError::bare(Kind::Internal))?
                .risk(),
        ),
        ToolsKind::Named => Tools::Named(rule.tool_names.iter().cloned().collect()),
    };
    Ok(mcp_access::Rule {
        id: rule.id,
        subject,
        tools,
        effect: rule.effect.effect(),
        guardrail: rule.guardrail,
        expires_at: rule.expires_at,
        cap,
        requested: rule.request_id.is_some(),
    })
}

fn tool_name_ok(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Whether the workspace's plan approves calls one by one (`Feature::McpApprovals`, Enterprise). Without it an
/// `approve` rule cannot be written, and a tool that would wait for a person is hidden instead.
async fn approvals_on(c: &mut PgConnection, org_id: Uuid) -> Result<bool, ApiError> {
    Ok(crate::plans::read(c, org_id)
        .await?
        .has(ls_entitlements::Feature::McpApprovals))
}

fn plan_approvals() -> ApiError {
    ApiError::new(
        Kind::PlanFeature,
        "Rules that wait for a person to approve each call are part of the Enterprise plan.",
    )
}

fn plan_groups() -> ApiError {
    ApiError::new(
        Kind::PlanFeature,
        "Rules for a group are part of the Team plan.",
    )
}

fn not_yours() -> ApiError {
    ApiError::new(
        Kind::PolicyDenied,
        "Only workspace owners and admins, or this server's stewards, change this rule.",
    )
}

fn not_your_agent() -> ApiError {
    ApiError::new(
        Kind::PolicyDenied,
        "Only workspace owners and admins, this server's stewards, or the user who connected the agent \
         (to narrow what it may do) change its rules.",
    )
}

/// The rule's shape, checked; the names sorted and without repeats.
fn checked_shape(input: &mut NewMcpRule) -> Result<(), ApiError> {
    if input.subject_kind.takes_id() != input.subject_id.is_some() {
        return Err(ApiError::validation(
            "`subject_id` is required for user, group, project and agent, and taken by no other kind",
        ));
    }
    match input.tools {
        ToolsKind::All => {
            if input.risk_max.is_some() || input.tool_names.is_some() {
                return Err(ApiError::validation(
                    "`tools: all` takes no `risk_max` and no `tool_names`",
                ));
            }
        }
        ToolsKind::Risk => {
            if input.risk_max.is_none() || input.tool_names.is_some() {
                return Err(ApiError::validation(
                    "`tools: risk` takes a `risk_max` and no `tool_names`",
                ));
            }
        }
        ToolsKind::Named => {
            let names = input.tool_names.take().unwrap_or_default();
            let names: BTreeSet<String> = names.into_iter().collect();
            if input.risk_max.is_some()
                || names.is_empty()
                || names.len() > MAX_NAMED
                || !names.iter().all(|n| tool_name_ok(n))
            {
                return Err(ApiError::validation(format!(
                    "`tools: named` takes 1 to {MAX_NAMED} `tool_names` of [A-Za-z0-9_.-]{{1,128}} and no `risk_max`"
                )));
            }
            input.tool_names = Some(names.into_iter().collect());
        }
    }
    if input
        .reason
        .as_ref()
        .is_some_and(|r| r.chars().count() > 500)
    {
        return Err(ApiError::validation("`reason` is at most 500 characters"));
    }
    if input
        .expires_at
        .is_some_and(|t| t <= OffsetDateTime::now_utc())
    {
        return Err(ApiError::validation("`expires_at` must be in the future"));
    }
    Ok(())
}

/// The subject must be one of the org's.
async fn require_subject(
    c: &mut PgConnection,
    kind: SubjectKind,
    id: Option<Uuid>,
) -> Result<(), ApiError> {
    let (Some(id), table) = (
        id,
        match kind {
            SubjectKind::User => "memberships WHERE user_id = $1",
            SubjectKind::Group => "groups WHERE id = $1",
            SubjectKind::Project => "projects WHERE id = $1",
            SubjectKind::Agent => "agents WHERE id = $1",
            _ => return Ok(()),
        },
    ) else {
        return Ok(());
    };
    // `table` is one of the fixed texts above, never input.
    let text = sqlx_core::sql_str::AssertSqlSafe(format!("SELECT 1 FROM {table}"));
    let found: Option<i32> = sql::query_scalar(text).bind(id).fetch_optional(c).await?;
    found.map(|_| ()).ok_or_else(|| {
        ApiError::validation(format!(
            "`subject_id` is not a {} of this org",
            kind.as_str()
        ))
    })
}

/// Whether the caller may add or remove this rule on this server, and whether the rule is a project admin's, held
/// to the server's project ceiling whenever it is read.
async fn may_write_rule(
    c: &mut PgConnection,
    access: &Access,
    org: &OrgBinding,
    server: &McpServer,
    rule: &NewMcpRule,
) -> Result<bool, ApiError> {
    let mut yours = false;
    if power(c, org, server.steward_group_id).await? >= Power::Steward {
        yours = rule.effect != RuleEffect::Deny
            && rules_by_permission_only(c, org, server.steward_group_id).await?
            && reaches_caller(c, access, org, rule.subject_kind, rule.subject_id).await?;
        if !yours {
            return Ok(false);
        }
        // As any member from here: a project admin gives up to the server's ceiling, and a member may hold back the
        // agents they connected.
    }
    match (rule.subject_kind, rule.subject_id) {
        (SubjectKind::Project, Some(project_id)) => {
            let reach = access.require_open(c, project_id).await?;
            if !policy::manages_production(&access.caller(), &reach.scope, project_id) {
                return Err(policy::not_a_project_manager(
                    &reach.scope,
                    project_id,
                    "set this project's rules on this server (or ask one of its stewards)",
                ));
            }
            if rule.effect == RuleEffect::Deny {
                return Ok(true);
            }
            let ceiling = server.project_grant_max.risk().ok_or_else(|| {
                ApiError::new(
                    Kind::PolicyDenied,
                    "This server's project admins may only deny: an owner or admin gives access.",
                )
            })?;
            let within = match rule.tools {
                ToolsKind::All => ceiling == Risk::Destructive,
                ToolsKind::Risk => rule.risk_max.is_some_and(|r| r.risk() <= ceiling),
                ToolsKind::Named => {
                    let names = rule.tool_names.clone().unwrap_or_default();
                    let risks: Vec<String> = sql::query_scalar(
                        "SELECT risk FROM mcp_server_tools WHERE server_id = $1 AND name = ANY($2)",
                    )
                    .bind(server.id)
                    .bind(&names)
                    .fetch_all(&mut *c)
                    .await?;
                    risks.len() == names.len()
                        && risks.iter().all(|r| {
                            Risk::parse(r).is_some_and(|r| r != Risk::Unreviewed && r <= ceiling)
                        })
                }
            };
            if within {
                Ok(true)
            } else {
                Err(ApiError::new(
                    Kind::PolicyDenied,
                    format!(
                        "A project admin gives reviewed tools up to {} on this server.",
                        server.project_grant_max.as_str()
                    ),
                ))
            }
        }
        (SubjectKind::Agent, Some(agent_id)) if rule.effect != RuleEffect::Allow => {
            let connected_by: Option<Option<Uuid>> =
                sql::query_scalar("SELECT connected_by FROM agent_profiles WHERE agent_id = $1")
                    .bind(agent_id)
                    .fetch_optional(&mut *c)
                    .await?;
            match (connected_by.flatten(), org.user) {
                (Some(by), Some(me)) if by == me => Ok(false),
                _ => Err(not_your_agent()),
            }
        }
        _ if yours => Err(not_for_yourself()),
        _ => Err(not_yours()),
    }
}

fn subject_text(kind: SubjectKind) -> Result<Text, ApiError> {
    Text::parse(kind.as_str()).map_err(|_| ApiError::bare(Kind::Internal))
}

fn effect_text(effect: RuleEffect) -> Result<Text, ApiError> {
    Text::parse(effect.effect().as_str()).map_err(|_| ApiError::bare(Kind::Internal))
}

fn guardrail_power() -> ApiError {
    ApiError::new(
        Kind::PolicyDenied,
        "Only an owner, an admin or one of this server's stewards writes a deny that a more specific allow can \
         override: leave `guardrail` out.",
    )
}

/// Whether a new rule is a guardrail: a deny is one unless it says `guardrail: false`; nothing else ever is.
fn guardrail_of(rule: &NewMcpRule) -> Result<bool, ApiError> {
    match (rule.effect, rule.guardrail) {
        (RuleEffect::Deny, g) => Ok(g.unwrap_or(true)),
        (_, Some(true)) => Err(ApiError::validation(
            "only a `deny` rule can be a `guardrail`",
        )),
        (_, _) => Ok(false),
    }
}

/// Adds a rule in the caller's transaction, checking who may. `groups` says whether a group may be the subject:
/// the paid build passes `true` once the plan includes groups.
pub async fn add_rule(
    c: &mut PgConnection,
    access: &Access,
    org: &OrgBinding,
    server_id: Uuid,
    mut input: NewMcpRule,
    groups: bool,
) -> Result<McpRule, ApiError> {
    checked_shape(&mut input)?;
    if input.subject_kind == SubjectKind::Group && !groups {
        return Err(plan_groups());
    }
    if input.effect == RuleEffect::Approve && !approvals_on(c, org.org_id).await? {
        return Err(plan_approvals());
    }
    let server = load_server(c, server_id, true).await?;
    require_subject(c, input.subject_kind, input.subject_id).await?;
    let guardrail = guardrail_of(&input)?;
    if input.effect == RuleEffect::Deny
        && !guardrail
        && power(c, org, server.steward_group_id).await? < Power::Steward
    {
        return Err(guardrail_power());
    }
    let capped = may_write_rule(c, access, org, &server, &input).await?;
    let count: i64 = sql::query_scalar(
        "SELECT count(*) FROM mcp_access_rules WHERE server_id = $1 AND request_id IS NULL",
    )
    .bind(server_id)
    .fetch_one(&mut *c)
    .await?;
    if count >= MAX_RULES {
        return Err(ApiError::conflict(format!(
            "a server has at most {MAX_RULES} rules"
        )));
    }
    let id_for = |k: SubjectKind| {
        (input.subject_kind == k)
            .then_some(input.subject_id)
            .flatten()
    };
    let row = sql::query(concat!(
        "INSERT INTO mcp_access_rules (org_id, server_id, subject_kind, user_id, group_id, project_id, agent_id, \
         tools, risk_max, tool_names, effect, expires_at, reason, capped, created_by, guardrail) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, coalesce($10, '{}'), $11, $12, coalesce($13, ''), $14, $15, \
         $16) \
         RETURNING ",
        rule_columns!()
    ))
    .bind(org.org_id)
    .bind(server_id)
    .bind(input.subject_kind.as_str())
    .bind(id_for(SubjectKind::User))
    .bind(id_for(SubjectKind::Group))
    .bind(id_for(SubjectKind::Project))
    .bind(id_for(SubjectKind::Agent))
    .bind(match input.tools {
        ToolsKind::All => "all",
        ToolsKind::Risk => "risk",
        ToolsKind::Named => "named",
    })
    .bind(input.risk_max.map(|r| r.risk().as_str()))
    .bind(input.tool_names.clone())
    .bind(input.effect.effect().as_str())
    .bind(input.expires_at)
    .bind(input.reason.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(capped)
    .bind(org.user)
    .bind(guardrail)
    .fetch_one(&mut *c)
    .await?;
    let rule = rule_from_row(&row)?;
    let event = audit::mcp_rule_changed(
        kind::MCP_RULE_ADDED,
        org.actor(),
        org.org_id,
        server_id,
        rule.id,
        subject_text(rule.subject_kind)?,
        effect_text(rule.effect)?,
    );
    audit::append(c, org.org_id, &event).await?;
    Ok(rule)
}

#[utoipa::path(
    get,
    path = "/v1/mcp-servers/{server_id}/rules",
    operation_id = "list_mcp_rules",
    tag = "mcp",
    summary = "A server's access rules (expired ones included)",
    params(("server_id" = String, Path, description = "Server id")),
    responses(
        (status = 200, description = "Oldest first", body = McpRuleList),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn rules(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
) -> Result<Json<McpRuleList>, ApiError> {
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let server = load_server(c, server_id, false).await?;
                // A member sees only the rules that cover them: everyone's, every user's agents', their own,
                // their groups', their projects' and their agents'. The rest is the workspace's wiring, which
                // they cannot change.
                let all = power(c, &org, server.steward_group_id).await? != Power::Member;
                let rows = sql::query(concat!(
                    "SELECT ",
                    rule_columns!(),
                    " FROM mcp_access_rules WHERE server_id = $1 AND ($3 OR subject_kind IN \
                       ('everyone', 'user_agents') \
                     OR (subject_kind = 'user' AND user_id = $4) \
                     OR (subject_kind = 'group' AND group_id IN \
                         (SELECT group_id FROM group_members WHERE user_id = $4)) \
                     OR (subject_kind = 'project' AND project_id IN \
                         (SELECT project_id FROM project_members WHERE user_id = $4 OR group_id IN \
                            (SELECT group_id FROM group_members WHERE user_id = $4))) \
                     OR (subject_kind = 'agent' AND agent_id IN \
                         (SELECT agent_id FROM agent_profiles WHERE connected_by = $4))) \
                       AND (request_id IS NULL OR expires_at > now()) \
                     ORDER BY request_id IS NOT NULL, created_at, id LIMIT $2"
                ))
                .bind(server_id)
                .bind(MAX_RULES + MAX_REQUESTED)
                .bind(all)
                .bind(org.user)
                .fetch_all(c)
                .await?;
                rows.iter()
                    .map(rule_from_row)
                    .collect::<Result<Vec<_>, _>>()
            })
        })
        .await?;
    Ok(Json(McpRuleList { items }))
}

#[utoipa::path(
    post,
    path = "/v1/mcp-servers/{server_id}/rules",
    operation_id = "create_mcp_rule",
    tag = "mcp",
    summary = "Add an access rule",
    description = "Owners, admins and the server's stewards add any rule; a project's admins add rules for \
                   their project up to the server's `project_grant_max` (and any deny); a member adds deny or \
                   approve rules for an agent they connected. A group subject is part of the Team plan; an \
                   `approve` rule, which waits for a person to approve each call, is part of the Enterprise plan.",
    params(("server_id" = String, Path, description = "Server id")),
    request_body = NewMcpRuleBody,
    responses(
        (status = 201, description = "Created", body = McpRule),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create_rule(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<NewMcpRuleBody>,
) -> Result<Response, ApiError> {
    let access = state.access(org);
    let rule = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let input = input.resolve(c).await?;
                add_rule(c, &access, &org, server_id, input, false).await
            })
        })
        .await?;
    Ok((StatusCode::CREATED, Json(rule)).into_response())
}

/// Removes a rule. Removing an allow takes what adding a deny would; removing a deny or approve takes what adding an
/// allow would, except that a member removes a deny or approve they added on an agent they connected.
#[utoipa::path(
    delete,
    path = "/v1/mcp-servers/{server_id}/rules/{rule_id}",
    operation_id = "delete_mcp_rule",
    tag = "mcp",
    summary = "Remove an access rule",
    params(
        ("server_id" = String, Path, description = "Server id"),
        ("rule_id" = String, Path, description = "Rule id"),
    ),
    responses(
        (status = 204, description = "Removed"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn delete_rule(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((server_id, rule_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let access = state.access(org);
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let server = load_server(c, server_id, true).await?;
                let row = sql::query(concat!(
                    "SELECT ",
                    rule_columns!(),
                    " FROM mcp_access_rules WHERE id = $1 AND server_id = $2"
                ))
                .bind(rule_id)
                .bind(server_id)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let rule = rule_from_row(&row)?;
                // Removing a deny or approve rule widens access: it takes what adding an allow would. One exception:
                // a member takes back a deny or approve they put on an agent they connected (their own narrowing),
                // which takes what adding it took.
                let own_narrowing = rule.subject_kind == SubjectKind::Agent
                    && rule.effect != RuleEffect::Allow
                    && rule.created_by.is_some()
                    && rule.created_by == org.user;
                let as_new = NewMcpRule {
                    subject_kind: rule.subject_kind,
                    subject_id: rule.subject_id,
                    tools: rule.tools,
                    risk_max: rule.risk_max,
                    tool_names: (rule.tools == ToolsKind::Named).then(|| rule.tool_names.clone()),
                    effect: if own_narrowing {
                        rule.effect
                    } else if rule.effect == RuleEffect::Allow {
                        RuleEffect::Deny
                    } else {
                        RuleEffect::Allow
                    },
                    guardrail: None,
                    expires_at: None,
                    reason: None,
                };
                may_write_rule(c, &access, &org, &server, &as_new).await?;
                sql::query("DELETE FROM mcp_access_rules WHERE id = $1")
                    .bind(rule_id)
                    .execute(&mut *c)
                    .await?;
                let event = audit::mcp_rule_changed(
                    kind::MCP_RULE_REMOVED,
                    org.actor(),
                    org.org_id,
                    server_id,
                    rule_id,
                    subject_text(rule.subject_kind)?,
                    effect_text(rule.effect)?,
                );
                audit::append(c, org.org_id, &event).await?;
                Ok::<_, ApiError>(StatusCode::NO_CONTENT)
            })
        })
        .await
}

// ---------------------------------------------------------------------------------------------------------------
// Decisions

/// What an agent gets on one tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = McpToolDecision)]
pub enum ToolDecision {
    Allow,
    /// Listed; each call waits for a person's approval.
    Approve,
    /// Not listed, and refused if called.
    Hide,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ToolAnswer {
    pub name: String,
    pub decision: ToolDecision,
    /// The rule that decided; `null` when none did.
    #[schema(required = true)]
    pub rule_id: Option<Uuid>,
    /// Why: `default` when the server's default access decided an allowed or approved tool; for a hidden tool,
    /// `server_off`, `no_rule` (no exception covers it and the default hides it) or `denied`.
    #[schema(required = true)]
    pub reason: Option<String>,
    /// The tool changed since its review and the server holds this agent's calls for it (`when_tool_changes`): without
    /// that the answer would be another.
    pub held_for_change: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AccessCheck {
    /// Whether the agent sees the server at all.
    pub reachable: bool,
    pub tools: Vec<ToolAnswer>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CheckQuery {
    /// The agent to check.
    pub agent_id: Uuid,
}

/// Who an agent is for the rules: its person, their groups, and the projects it works in.
pub async fn caller_of(
    c: &mut PgConnection,
    source: &Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    agent_id: Uuid,
) -> Result<mcp_access::Caller, ApiError> {
    callers_of(c, source, org_id, &[agent_id])
        .await?
        .remove(&agent_id)
        .ok_or_else(|| ApiError::validation("`agent_id` is not an agent of this org"))
}

/// [`caller_of`] for many agents: a fixed number of statements whatever their count, and a few for each user who
/// passed access on to one of them. An id that is not an agent of the org is
/// left out.
async fn callers_of(
    c: &mut PgConnection,
    source: &Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    agent_ids: &[Uuid],
) -> Result<std::collections::BTreeMap<Uuid, mcp_access::Caller>, ApiError> {
    use std::collections::BTreeMap;
    let people: Vec<(Uuid, Option<Uuid>, Option<String>)> = sql::query_as(
        "SELECT a.id, p.connected_by, a.limits::text FROM agents a \
         LEFT JOIN agent_profiles p ON p.agent_id = a.id WHERE a.id = ANY($1)",
    )
    .bind(agent_ids)
    .fetch_all(&mut *c)
    .await?;
    let persons: Vec<Uuid> = people.iter().filter_map(|(_, p, _)| *p).collect();
    let memberships: Vec<(Uuid, Uuid)> =
        sql::query_as("SELECT user_id, group_id FROM group_members WHERE user_id = ANY($1)")
            .bind(&persons)
            .fetch_all(&mut *c)
            .await?;
    let mut groups_of: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
    for (user, group) in &memberships {
        groups_of.entry(*user).or_default().insert(*group);
    }
    let all_groups: Vec<Uuid> = memberships.iter().map(|(_, g)| *g).collect();
    let managers: BTreeSet<Uuid> = sql::query_scalar(
        "SELECT user_id FROM memberships WHERE user_id = ANY($1) AND role IN ('owner', 'admin')",
    )
    .bind(&persons)
    .fetch_all(&mut *c)
    .await?
    .into_iter()
    .collect();
    let ended = policy::ended_with_giver(
        c,
        source,
        org_id,
        policy::Passed {
            agents: Some(agent_ids),
            keys: Some(&[]),
        },
    )
    .await?;
    let scoped: Vec<(Uuid, Uuid)> = sql::query_as(
        "SELECT agent_id, project_id FROM agent_grants WHERE secret_id IS NULL AND agent_id = ANY($1) \
           AND id <> ALL($2) AND (expires_at IS NULL OR expires_at > now())",
    )
    .bind(agent_ids)
    .bind(&ended)
    .fetch_all(&mut *c)
    .await?;
    let members: Vec<(Option<Uuid>, Option<Uuid>, Uuid)> = sql::query_as(
        "SELECT user_id, group_id, project_id FROM project_members \
         WHERE user_id = ANY($1) OR group_id = ANY($2)",
    )
    .bind(&persons)
    .bind(&all_groups)
    .fetch_all(&mut *c)
    .await?;
    let mut out = BTreeMap::new();
    for (agent, person, limits) in people {
        let limits: Option<ls_agent_token::limits::Limits> = limits
            .map(|t| serde_json::from_str(&t))
            .transpose()
            .map_err(|_| ApiError::bare(Kind::Internal))?;
        let groups = person
            .and_then(|p| groups_of.get(&p).cloned())
            .unwrap_or_default();
        let mut projects: BTreeSet<Uuid> = scoped
            .iter()
            .filter(|(a, _)| *a == agent)
            .map(|(_, p)| *p)
            .collect();
        projects.extend(
            members
                .iter()
                .filter(|(u, g, _)| {
                    (u.is_some() && *u == person) || g.is_some_and(|g| groups.contains(&g))
                })
                .map(|(_, _, p)| *p),
        );
        out.insert(
            agent,
            mcp_access::Caller {
                agent,
                person,
                groups,
                projects,
                manager: person.is_some_and(|p| managers.contains(&p)),
                no_servers: limits
                    .is_some_and(|l| l.mcp() == ls_agent_token::limits::McpAccess::Deny),
            },
        );
    }
    Ok(out)
}

/// The user as the caller of any agent of theirs that nothing was decided for in particular.
async fn as_user(c: &mut PgConnection, user: Uuid) -> Result<mcp_access::Caller, ApiError> {
    let groups: Vec<Uuid> =
        sql::query_scalar("SELECT group_id FROM group_members WHERE user_id = $1")
            .bind(user)
            .fetch_all(&mut *c)
            .await?;
    // As `callers_of` puts an agent in projects: its user's, and those of its own whole-project grants.
    let projects: Vec<Uuid> = sql::query_scalar(
        "SELECT project_id FROM project_members WHERE user_id = $1 OR group_id = ANY($2) \
         UNION SELECT g.project_id FROM agent_grants g JOIN agent_profiles p ON p.agent_id = g.agent_id \
         WHERE p.connected_by = $1 AND g.secret_id IS NULL AND (g.expires_at IS NULL OR g.expires_at > now())",
    )
    .bind(user)
    .bind(&groups)
    .fetch_all(&mut *c)
    .await?;
    Ok(mcp_access::Caller {
        // No agent of theirs in particular: a rule on one agent only narrows what its user has.
        agent: Uuid::nil(),
        person: Some(user),
        groups: groups.into_iter().collect(),
        projects: projects.into_iter().collect(),
        manager: false,
        no_servers: false,
    })
}

/// What a yes to an access request would do on a server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct WouldOpen {
    /// Tools it opens beyond what the server's other rules and its defaults give.
    pub opens: i32,
    /// Tools that stay closed.
    pub closed: i32,
    /// Whether any of them is closed to the agent now, other requests counted.
    pub new: bool,
    /// Whether the agent sees the server now.
    pub reached: bool,
}

/// Whom a request for a server is for: one agent, or any agent of a user.
#[derive(Debug, Clone, Copy)]
pub(super) enum AskedFor {
    Agent(Uuid),
    User(Uuid),
}

impl AskedFor {
    fn subject(self) -> Subject {
        match self {
            Self::Agent(a) => Subject::Agent(a),
            Self::User(u) => Subject::User(u),
        }
    }
}

/// Whom a request is for, as the caller of a tool. `None` for an agent that is gone.
async fn asked_for(
    c: &mut PgConnection,
    source: &Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    who: AskedFor,
) -> Result<Option<mcp_access::Caller>, ApiError> {
    Ok(match who {
        AskedFor::Agent(agent) => callers_of(c, source, org_id, &[agent])
            .await?
            .remove(&agent),
        AskedFor::User(user) => Some(as_user(c, user).await?),
    })
}

/// The rules that no access request gave.
fn lasting_rules(rules: &[mcp_access::Rule]) -> Vec<mcp_access::Rule> {
    rules.iter().filter(|r| !r.requested).cloned().collect()
}

/// The rule a yes to a request writes.
fn requested_rule(who: AskedFor, risk: RuleRisk) -> mcp_access::Rule {
    mcp_access::Rule {
        id: Uuid::nil(),
        subject: who.subject(),
        tools: Tools::UpTo(risk.risk()),
        effect: mcp_access::Effect::Allow,
        guardrail: false,
        expires_at: None,
        cap: None,
        requested: true,
    }
}

async fn tools_of(
    c: &mut PgConnection,
    server_id: Uuid,
) -> Result<Vec<mcp_access::StoredTool>, ApiError> {
    sql::query(concat!(
        "SELECT ",
        stored_tool_columns!(),
        " FROM mcp_server_tools WHERE server_id = $1 ORDER BY name LIMIT $2"
    ))
    .bind(server_id)
    .bind(MAX_TOOLS as i64)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(stored_tool)
    .collect()
}

/// What a rule for `who`, up to `risk`, would open on the server. Nothing for an agent that is gone.
pub(super) async fn would_open(
    c: &mut PgConnection,
    source: &Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    server: &McpServer,
    who: AskedFor,
    risk: RuleRisk,
) -> Result<WouldOpen, ApiError> {
    let Some(caller) = asked_for(c, source, org_id, who).await? else {
        return Ok(WouldOpen::default());
    };
    let now = OffsetDateTime::now_utc();
    let current = eval_rules(c, server).await?;
    let lasting = lasting_rules(&current);
    let mut with = lasting.clone();
    with.push(requested_rule(who, risk));
    let enabled = server_on(server) && !caller.no_servers;
    let changes = server.when_tool_changes.eval()?;
    let approvals = approvals_on(c, org_id).await?;
    let tools = tools_of(c, server.id).await?;
    let shut = |rules: &[mcp_access::Rule], tool: &mcp_access::StoredTool| {
        let decides = mcp_access::ServerAccess {
            enabled,
            defaults: &server.default_access,
            rules,
            changes: &changes,
            approvals,
        };
        matches!(
            decides.verdict(&caller, tool, now).decision,
            mcp_access::Decision::Hide { .. }
        )
    };
    let mut out = WouldOpen {
        reached: mcp_access::reachable_with(
            &caller,
            enabled,
            &server.default_access,
            &current,
            now,
        ),
        ..WouldOpen::default()
    };
    for tool in &tools {
        if shut(&with, tool) {
            out.closed += 1;
        } else if shut(&lasting, tool) {
            out.opens += 1;
            out.new |= shut(&current, tool);
        }
    }
    Ok(out)
}

/// Whether the user's own agents may use, by the server's defaults and rules with no end, every tool that a yes to such a
/// request would open to `who`, and as freely: a tool whose calls wait for approval is not theirs to give without it.
/// What a manager may give without being a steward of the server.
pub(super) async fn has_what_it_opens(
    c: &mut PgConnection,
    source: &Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    server: &McpServer,
    user: Uuid,
    who: AskedFor,
    risk: RuleRisk,
) -> Result<bool, ApiError> {
    let Some(asker) = asked_for(c, source, org_id, who).await? else {
        return Ok(false);
    };
    let user = as_user(c, user).await?;
    let now = OffsetDateTime::now_utc();
    let lasting = lasting_rules(&eval_rules(c, server).await?);
    let mut with = lasting.clone();
    with.push(requested_rule(who, risk));
    let endless: Vec<mcp_access::Rule> = lasting
        .iter()
        .filter(|r| r.expires_at.is_none())
        .cloned()
        .collect();
    let changes = server.when_tool_changes.eval()?;
    let approvals = approvals_on(c, org_id).await?;
    let strict =
        |caller: &mcp_access::Caller, rules: &[mcp_access::Rule], tool: &mcp_access::StoredTool| {
            let decides = mcp_access::ServerAccess {
                enabled: server_on(server) && !caller.no_servers,
                defaults: &server.default_access,
                rules,
                changes: &changes,
                approvals,
            };
            decides.verdict(caller, tool, now).decision.strictness()
        };
    Ok(tools_of(c, server.id).await?.iter().all(|tool| {
        let given = strict(&asker, &with, tool);
        // A rule of the manager's that ends may narrow what they give, never widen it: the stricter answer counts.
        let own = strict(&user, &lasting, tool).max(strict(&user, &endless, tool));
        given >= strict(&asker, &lasting, tool) || own <= given
    }))
}

/// The server an agent names: by its slug, else by its name.
pub(super) async fn server_named(
    c: &mut PgConnection,
    name: &str,
) -> Result<Option<Uuid>, ApiError> {
    Ok(sql::query_scalar(
        "SELECT id FROM mcp_servers WHERE slug = lower($1) OR lower(display_name) = lower($1) \
         ORDER BY slug = lower($1) DESC, id LIMIT 1",
    )
    .bind(name)
    .fetch_optional(c)
    .await?)
}

/// Writes the rule that a yes to an access request gives.
pub(super) async fn give_requested(
    c: &mut PgConnection,
    org: &OrgBinding,
    server_id: Uuid,
    who: AskedFor,
    risk: RuleRisk,
    (request_id, ends): (Uuid, OffsetDateTime),
) -> Result<(), ApiError> {
    let (kind, user, agent) = match who {
        AskedFor::User(u) => (SubjectKind::User, Some(u), None),
        AskedFor::Agent(a) => (SubjectKind::Agent, None, Some(a)),
    };
    let rule: Uuid = sql::query_scalar(
        "INSERT INTO mcp_access_rules (org_id, server_id, subject_kind, user_id, agent_id, tools, risk_max, effect, \
           expires_at, created_by, request_id) \
         VALUES ($1, $2, $3, $4, $5, 'risk', $6, 'allow', $7, $8, $9) RETURNING id",
    )
    .bind(org.org_id)
    .bind(server_id)
    .bind(kind.as_str())
    .bind(user)
    .bind(agent)
    .bind(risk.risk().as_str())
    .bind(ends)
    .bind(org.user)
    .bind(request_id)
    .fetch_one(&mut *c)
    .await?;
    let event = audit::mcp_rule_changed(
        kind::MCP_RULE_ADDED,
        org.actor(),
        org.org_id,
        server_id,
        rule,
        subject_text(kind)?,
        effect_text(RuleEffect::Allow)?,
    );
    audit::append(c, org.org_id, &audit::by_request(event, request_id)).await?;
    Ok(())
}

async fn eval_rules(
    c: &mut PgConnection,
    server: &McpServer,
) -> Result<Vec<mcp_access::Rule>, ApiError> {
    let rows = sql::query(concat!(
        "SELECT ",
        rule_columns!(),
        " FROM mcp_access_rules WHERE server_id = $1 AND (request_id IS NULL OR expires_at > now()) \
         ORDER BY request_id IS NOT NULL LIMIT $2"
    ))
    .bind(server.id)
    .bind(MAX_RULES + MAX_REQUESTED)
    .fetch_all(c)
    .await?;
    rows.iter()
        .map(|r| eval_rule(r, server.project_grant_max))
        .collect()
}

/// Which of `servers` the signed-in user may sign in to: those they manage, and those whose rules or defaults open
/// something to the agents they connect. Whether a server is switched on does not matter here.
pub(super) async fn open_to_me(
    c: &mut PgConnection,
    org: &OrgBinding,
    servers: &[&McpServer],
) -> Result<BTreeSet<Uuid>, ApiError> {
    let all = || servers.iter().map(|s| s.id).collect::<BTreeSet<_>>();
    let Some(me) = org.user else {
        return Ok(BTreeSet::new());
    };
    if servers.is_empty() || workspace_power(org) > Power::Member {
        return Ok(all());
    }
    let caller = as_user(c, me).await?;
    // An access request for one agent of theirs: that agent signs in there with its user's account.
    let my_agents: BTreeSet<Uuid> =
        sql::query_scalar("SELECT agent_id FROM agent_profiles WHERE connected_by = $1")
            .bind(me)
            .fetch_all(&mut *c)
            .await?
            .into_iter()
            .collect();
    let rows = sql::query(concat!(
        "SELECT ",
        rule_columns!(),
        " FROM mcp_access_rules WHERE server_id = ANY($1) AND (request_id IS NULL OR expires_at > now())"
    ))
    .bind(servers.iter().map(|s| s.id).collect::<Vec<_>>())
    .fetch_all(c)
    .await?;
    let mut rules: std::collections::BTreeMap<Uuid, Vec<mcp_access::Rule>> = Default::default();
    for r in &rows {
        let server_id: Uuid = r.try_get("server_id")?;
        if let Some(s) = servers.iter().find(|s| s.id == server_id) {
            let mut rule = eval_rule(r, s.project_grant_max)?;
            if matches!(rule.subject, Subject::Agent(a) if rule.requested && my_agents.contains(&a))
            {
                rule.subject = Subject::User(me);
            }
            rules.entry(server_id).or_default().push(rule);
        }
    }
    let now = OffsetDateTime::now_utc();
    Ok(servers
        .iter()
        .filter(|s| {
            let rules = rules.get(&s.id).map_or(&[][..], Vec::as_slice);
            s.steward_group_id
                .is_some_and(|g| caller.groups.contains(&g))
                || (mcp_access::reachable_with(&caller, true, &s.default_access, rules, now)
                    && !mcp_access::denied_all(&caller, rules, now))
        })
        .map(|s| s.id)
        .collect())
}

fn answer(name: String, v: mcp_access::Verdict) -> ToolAnswer {
    let d = v.decision;
    let (decision, reason) = match d {
        mcp_access::Decision::Allow { rule } => (
            ToolDecision::Allow,
            rule.is_none().then(|| "default".to_owned()),
        ),
        mcp_access::Decision::Approve { rule } => (
            ToolDecision::Approve,
            rule.is_none().then(|| "default".to_owned()),
        ),
        mcp_access::Decision::Hide { reason, .. } => {
            (ToolDecision::Hide, Some(reason.as_str().to_owned()))
        }
    };
    ToolAnswer {
        name,
        decision,
        rule_id: d.rule(),
        reason,
        held_for_change: v.held_for_change,
    }
}

/// The decisions for an agent on a server's known tools, for a person checking the rules.
#[utoipa::path(
    get,
    path = "/v1/mcp-servers/{server_id}/check",
    operation_id = "check_mcp_access",
    tag = "mcp",
    summary = "What an agent gets on a server's tools",
    params(
        ("server_id" = String, Path, description = "Server id"),
        CheckQuery,
    ),
    responses(
        (status = 200, description = "OK", body = AccessCheck),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn check(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<CheckQuery>,
) -> Result<Json<AccessCheck>, ApiError> {
    let source = state.project_access();
    let access = state.access(org);
    let out = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let server = load_server(c, server_id, false).await?;
                // An agent that does not exist answers as one the caller may not see: a `404`, so the answer does
                // not tell a member which agent ids exist. Managers get `caller_of`'s plain validation error.
                if !org.has(Permission::AgentsView)
                    && crate::agent_rights::agent_people(c, q.agent_id)
                        .await?
                        .is_none()
                {
                    return Err(ApiError::not_found());
                }
                let caller = caller_of(c, &source, org.org_id, q.agent_id).await?;
                // The same rule as an agent's access page: managers, the agent's own people, or a member of one of
                // its projects. Anyone else learns nothing about the agent.
                may_see_agent(c, &org, &access, q.agent_id, &caller).await?;
                let rules = eval_rules(c, &server).await?;
                let tools = sql::query(concat!(
                    "SELECT ",
                    stored_tool_columns!(),
                    " FROM mcp_server_tools WHERE server_id = $1 ORDER BY name LIMIT $2"
                ))
                .bind(server_id)
                .bind(MAX_TOOLS as i64)
                .fetch_all(&mut *c)
                .await?;
                let now = OffsetDateTime::now_utc();
                let enabled = server_on(&server);
                let approvals = approvals_on(c, org.org_id).await?;
                let changes = server.when_tool_changes.eval()?;
                let decides = mcp_access::ServerAccess {
                    enabled,
                    defaults: &server.default_access,
                    rules: &rules,
                    changes: &changes,
                    approvals,
                };
                let mut answers = Vec::with_capacity(tools.len());
                for r in &tools {
                    let tool = stored_tool(r)?;
                    let v = decides.verdict(&caller, &tool, now);
                    answers.push(answer(tool.name, v));
                }
                Ok::<_, ApiError>(AccessCheck {
                    reachable: mcp_access::reachable_with(
                        &caller,
                        enabled,
                        &server.default_access,
                        &rules,
                        now,
                    ),
                    tools: answers,
                })
            })
        })
        .await?;
    Ok(Json(out))
}

/// A change to try before saving it: new defaults, an exception to add, an exception to remove, or any mix. Leave all
/// out to see only which exceptions change nothing today.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AccessPreviewRequest {
    pub default_access: Option<Defaults>,
    pub add_rule: Option<NewMcpRuleBody>,
    pub remove_rule_id: Option<Uuid>,
}

/// One agent's answer on one tool that the change would move.
#[derive(Debug, Serialize, ToSchema)]
pub struct AccessChange {
    pub agent_id: Uuid,
    pub agent_name: String,
    pub tool: String,
    pub before: ToolDecision,
    pub after: ToolDecision,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AccessPreview {
    /// The answers that would move, agents by name then tools by name; at most 500.
    pub changes: Vec<AccessChange>,
    /// How many agents would gain or lose anything.
    pub agents_changed: usize,
    /// How many agents were checked.
    pub agents_checked: usize,
    /// The workspace has more agents, or more changes, than were checked or listed.
    pub truncated: bool,
    /// Exceptions that, after the change, decide nothing differently from what agents would get without them: the
    /// defaults or a broader exception already give the same. Worth a look, never removed by themselves. `null` when
    /// the server has too many rules, tools and agents to work it out in one answer.
    #[schema(required = true)]
    pub unchanged_by: Option<Vec<Uuid>>,
}

const MAX_PREVIEW_CHANGES: usize = 500;
/// About how many single decisions one preview may make before it stops checking more agents.
const PREVIEW_BUDGET: usize = 40_000_000;

/// What a change to the server's defaults or exceptions would do, before anyone saves it: every agent of the workspace
/// against every known tool, before and after. Owners, admins and the server's stewards only, since it shows every
/// agent's access.
#[utoipa::path(
    post,
    path = "/v1/mcp-servers/{server_id}/access-preview",
    operation_id = "preview_mcp_access",
    tag = "mcp",
    summary = "Preview what a change to a server's access would do",
    params(("server_id" = String, Path, description = "Server id")),
    request_body = AccessPreviewRequest,
    responses(
        (status = 200, description = "OK", body = AccessPreview),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn preview(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<AccessPreviewRequest>,
) -> Result<Json<AccessPreview>, ApiError> {
    let source = state.project_access();
    let out = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let server = load_server(c, server_id, false).await?;
                if power(c, &org, server.steward_group_id).await? == Power::Member {
                    return Err(org.refused(Permission::McpRules, ApiError::forbidden()));
                }
                let before_rules = eval_rules(c, &server).await?;
                let mut after_rules = before_rules.clone();
                if let Some(id) = input.remove_rule_id {
                    let len = after_rules.len();
                    after_rules.retain(|r| r.id != id);
                    if after_rules.len() == len {
                        return Err(ApiError::validation(
                            "`remove_rule_id` is not a rule of this server",
                        ));
                    }
                }
                if let Some(body) = input.add_rule {
                    let mut rule = body.resolve(c).await?;
                    checked_shape(&mut rule)?;
                    let guardrail = guardrail_of(&rule)?;
                    require_subject(c, rule.subject_kind, rule.subject_id).await?;
                    let trial = McpRule {
                        id: Uuid::nil(),
                        server_id,
                        subject_kind: rule.subject_kind,
                        subject_id: rule.subject_id,
                        tools: rule.tools,
                        risk_max: rule.risk_max,
                        tool_names: rule.tool_names.unwrap_or_default(),
                        effect: rule.effect,
                        guardrail,
                        expires_at: rule.expires_at,
                        reason: None,
                        created_by: org.user,
                        created_at: OffsetDateTime::now_utc(),
                        request_id: None,
                    };
                    after_rules.push(eval_of(&trial, None)?);
                }
                let before_defaults = server.default_access;
                let after_defaults = input.default_access.unwrap_or(before_defaults);
                let tools: Vec<mcp_access::StoredTool> = sql::query(concat!(
                    "SELECT ",
                    stored_tool_columns!(),
                    " FROM mcp_server_tools WHERE server_id = $1 ORDER BY name LIMIT $2"
                ))
                .bind(server_id)
                .bind(MAX_TOOLS as i64)
                .fetch_all(&mut *c)
                .await?
                .iter()
                .map(stored_tool)
                .collect::<Result<_, _>>()?;
                let per_agent =
                    tools.len().max(1) * (before_rules.len() + after_rules.len()).max(1);
                let max_agents = (PREVIEW_BUDGET / per_agent).clamp(1, 5000);
                let agents: Vec<(Uuid, String)> =
                    sql::query_as("SELECT id, name FROM agents ORDER BY name, id LIMIT $1")
                        .bind(max_agents as i64 + 1)
                        .fetch_all(&mut *c)
                        .await?;
                let mut truncated = agents.len() > max_agents;
                let agents = &agents[..agents.len().min(max_agents)];
                let ids: Vec<Uuid> = agents.iter().map(|(id, _)| *id).collect();
                let callers = callers_of(c, &source, org.org_id, &ids).await?;
                let enabled = server_on(&server);
                let approvals = approvals_on(c, org.org_id).await?;
                let now = OffsetDateTime::now_utc();
                let on_change = server.when_tool_changes.eval()?;
                let decision = |caller: &mcp_access::Caller,
                                defaults: &Defaults,
                                rules: &[mcp_access::Rule],
                                tool: &mcp_access::StoredTool| {
                    let decides = mcp_access::ServerAccess {
                        enabled,
                        defaults,
                        rules,
                        changes: &on_change,
                        approvals,
                    };
                    answer(String::new(), decides.verdict(caller, tool, now)).decision
                };
                let mut changes = Vec::new();
                let mut agents_changed = 0;
                for (agent_id, agent_name) in agents {
                    let Some(caller) = callers.get(agent_id) else {
                        continue;
                    };
                    let mut moved = false;
                    for tool in &tools {
                        let before = decision(caller, &before_defaults, &before_rules, tool);
                        let after = decision(caller, &after_defaults, &after_rules, tool);
                        if before != after {
                            moved = true;
                            if changes.len() < MAX_PREVIEW_CHANGES {
                                changes.push(AccessChange {
                                    agent_id: *agent_id,
                                    agent_name: agent_name.clone(),
                                    tool: tool.name.clone(),
                                    before,
                                    after,
                                });
                            } else {
                                truncated = true;
                            }
                        }
                    }
                    if moved {
                        agents_changed += 1;
                    }
                }
                // An exception changes nothing when, without it, every checked agent gets the same on every tool.
                let rule_work = per_agent * after_rules.len() * agents.len();
                let unchanged_by = (!truncated && rule_work <= PREVIEW_BUDGET).then(|| {
                    after_rules
                        .iter()
                        .filter(|r| !r.id.is_nil())
                        .filter(|r| {
                            let without: Vec<mcp_access::Rule> = after_rules
                                .iter()
                                .filter(|o| o.id != r.id)
                                .cloned()
                                .collect();
                            agents.iter().all(|(id, _)| {
                                callers.get(id).is_none_or(|caller| {
                                    tools.iter().all(|tool| {
                                        decision(caller, &after_defaults, &after_rules, tool)
                                            == decision(caller, &after_defaults, &without, tool)
                                    })
                                })
                            })
                        })
                        .map(|r| r.id)
                        .collect()
                });
                Ok::<_, ApiError>(AccessPreview {
                    changes,
                    agents_changed,
                    agents_checked: agents.len(),
                    truncated,
                    unchanged_by,
                })
            })
        })
        .await?;
    Ok(Json(out))
}

/// Records what the gateway saw a server list and reads back each tool's review, in two statements whatever the
/// count. A name listed twice counts once, as first listed, so a later listing never resets its review. A row is
/// written only when something about the tool changed or its `last_seen` is a minute old, so the hot path mostly
/// reads.
async fn record_tools(
    c: &mut PgConnection,
    org_id: Uuid,
    server_id: Uuid,
    seen: Vec<SeenTool>,
) -> Result<Vec<mcp_access::StoredTool>, ApiError> {
    let mut names = BTreeSet::new();
    let seen: Vec<SeenTool> = seen
        .into_iter()
        .filter(|t| names.insert(t.name.clone()))
        .collect();
    if seen.is_empty() {
        return Ok(Vec::new());
    }
    let names: Vec<&str> = seen.iter().map(|t| t.name.as_str()).collect();
    let titles: Vec<Option<&str>> = seen.iter().map(|t| t.title.as_deref()).collect();
    let hashes: Vec<Option<&str>> = seen
        .iter()
        .map(|t| t.description_sha256.as_deref())
        .collect();
    let descriptions: Vec<Option<&str>> = seen.iter().map(|t| t.description.as_deref()).collect();
    let read_only: Vec<Option<bool>> = seen.iter().map(|t| t.read_only_hint).collect();
    let destructive: Vec<Option<bool>> = seen.iter().map(|t| t.destructive_hint).collect();
    let schemas: Vec<Option<String>> = seen
        .iter()
        .map(|t| t.input_schema.as_ref().map(serde_json::Value::to_string))
        .collect();
    // Only a schema that differs from the stored one is compared here, so a server that did not change costs one read.
    // The rows stay locked, in the order the write below takes them.
    let differ: Vec<(String, String, String)> = sql::query_as(
        "SELECT t.name, t.input_schema::text, u.schema FROM unnest($2::text[], $3::text[]) \
             WITH ORDINALITY AS u(name, schema, n) \
           JOIN mcp_server_tools t ON t.server_id = $1 AND t.name = u.name \
          WHERE u.schema IS NOT NULL AND t.input_schema IS NOT NULL AND t.input_schema <> u.schema::jsonb \
          ORDER BY u.n FOR UPDATE OF t",
    )
    .bind(server_id)
    .bind(&names)
    .bind(&schemas)
    .fetch_all(&mut *c)
    .await?;
    let mut broken = BTreeSet::new();
    for (name, old, new) in differ {
        if !crate::mcp_schema::breaks(&json(&old)?, &json(&new)?).is_empty() {
            broken.insert(name);
        }
    }
    // The change times are read from the clock while the row is locked, not from the start of the transaction: a review
    // that committed in between did not see the change, and must not come out newer than it.
    let breaks: Vec<bool> = names.iter().map(|n| broken.contains(*n)).collect();
    sql::query(
        "INSERT INTO mcp_server_tools AS t (org_id, server_id, name, title, description_sha256, read_only_hint, \
           destructive_hint, description, input_schema, schema_changed_at) \
         SELECT $1, $2, u.name, u.title, u.hash, u.ro, u.de, u.descr, u.schema::jsonb, \
                CASE WHEN u.breaks THEN clock_timestamp() END \
           FROM unnest($3::text[], $4::text[], $5::text[], $6::boolean[], $7::boolean[], $8::text[], $9::text[], \
                       $10::boolean[]) AS u(name, title, hash, ro, de, descr, schema, breaks) \
         ON CONFLICT (org_id, server_id, name) DO UPDATE SET \
           title = excluded.title, last_seen = now(), \
           description_sha256 = excluded.description_sha256, \
           previous_description = CASE WHEN t.description_sha256 IS DISTINCT FROM excluded.description_sha256 \
                  AND (t.changed_at IS NULL OR t.reviewed_at >= t.changed_at) \
                  THEN t.description ELSE t.previous_description END, \
           description = CASE WHEN excluded.description IS NOT NULL THEN excluded.description \
                  WHEN t.description_sha256 IS NOT DISTINCT FROM excluded.description_sha256 THEN t.description END, \
           changed_at = CASE WHEN t.description_sha256 IS DISTINCT FROM excluded.description_sha256 \
                  THEN clock_timestamp() ELSE t.changed_at END, \
           previous_input_schema = CASE WHEN excluded.schema_changed_at IS NOT NULL \
                  AND (t.schema_changed_at IS NULL OR t.reviewed_at >= t.schema_changed_at) \
                  THEN t.input_schema ELSE t.previous_input_schema END, \
           input_schema = coalesce(excluded.input_schema, t.input_schema), \
           schema_changed_at = coalesce(excluded.schema_changed_at, t.schema_changed_at), \
           (previous_read_only_hint, previous_destructive_hint) = (SELECT \
              CASE WHEN h.first THEN t.read_only_hint ELSE t.previous_read_only_hint END, \
              CASE WHEN h.first THEN t.destructive_hint ELSE t.previous_destructive_hint END \
              FROM (SELECT (t.read_only_hint, t.destructive_hint) \
                             IS DISTINCT FROM (excluded.read_only_hint, excluded.destructive_hint) \
                           AND (t.hints_changed_at IS NULL OR t.reviewed_at >= t.hints_changed_at) AS first) h), \
           hints_changed_at = CASE WHEN (t.read_only_hint, t.destructive_hint) \
                    IS DISTINCT FROM (excluded.read_only_hint, excluded.destructive_hint) \
                  THEN clock_timestamp() ELSE t.hints_changed_at END, \
           read_only_hint = excluded.read_only_hint, destructive_hint = excluded.destructive_hint \
         WHERE t.description_sha256 IS DISTINCT FROM excluded.description_sha256 \
            OR t.title IS DISTINCT FROM excluded.title \
            OR t.read_only_hint IS DISTINCT FROM excluded.read_only_hint \
            OR t.destructive_hint IS DISTINCT FROM excluded.destructive_hint \
            OR (excluded.input_schema IS NOT NULL AND t.input_schema IS DISTINCT FROM excluded.input_schema) \
            OR (excluded.description IS NOT NULL AND t.description IS DISTINCT FROM excluded.description) \
            OR t.last_seen < now() - interval '1 minute'",
    )
    .bind(org_id)
    .bind(server_id)
    .bind(&names)
    .bind(&titles)
    .bind(&hashes)
    .bind(&read_only)
    .bind(&destructive)
    .bind(&descriptions)
    .bind(&schemas)
    .bind(&breaks)
    .execute(&mut *c)
    .await?;
    let rows = sql::query(concat!(
        "SELECT ",
        stored_tool_columns!(),
        " FROM mcp_server_tools WHERE server_id = $1 AND name = ANY($2)"
    ))
    .bind(server_id)
    .bind(&names)
    .fetch_all(&mut *c)
    .await?;
    let mut known = std::collections::BTreeMap::new();
    for r in &rows {
        let tool = stored_tool(r)?;
        known.insert(tool.name.clone(), tool);
    }
    names
        .into_iter()
        .map(|name| {
            known
                .remove(name)
                .ok_or_else(|| ApiError::bare(Kind::Internal))
        })
        .collect()
}

/// A server serves only when it is on and, if it needs a secret, still has one.
fn server_on(server: &McpServer) -> bool {
    server.enabled && (server.auth != ServerAuth::SecretHeader || server.secret_id.is_some())
}

/// A tool as the gateway saw it in the server's `tools/list`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SeenTool {
    pub name: String,
    pub title: Option<String>,
    /// SHA-256 of the tool's description, lowercase hex.
    pub description_sha256: Option<String>,
    /// The description itself, at most 2000 characters with no control characters; stored for an admin's review
    /// and replaced each time the gateway lists the tools again.
    #[serde(default)]
    #[schema(max_length = 2000)]
    pub description: Option<String>,
    pub read_only_hint: Option<bool>,
    pub destructive_hint: Option<bool>,
    /// The tool's input schema without its texts (titles, descriptions, examples), or `{"$sha256": "..."}` when that is
    /// too large; at most 20000 bytes. Left out by an older gateway: the stored one is kept.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub input_schema: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DecisionsRequest {
    pub agent_id: Uuid,
    /// Every tool the server listed, at most 500. Leave empty to ask only whether the agent reaches the server.
    pub tools: Vec<SeenTool>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DecisionsAnswer {
    pub reachable: bool,
    pub tools: Vec<ToolAnswer>,
}

/// Keeps that the server works (`ok`): the gateway listed its tools, or an agent's call worked after failures. At most
/// once a minute while nothing changes, and the row is locked only when it changes, so a busy server costs one read.
/// The trigger of migration 0095 ends a disconnect and a run of failures; owners and admins are told when the server
/// works again ([`audit::mcp_server_link_changed`]).
async fn record_link_ok(
    c: &mut PgConnection,
    org_id: Uuid,
    server_id: Uuid,
) -> Result<(), ApiError> {
    let written: Option<(Option<OffsetDateTime>, Option<OffsetDateTime>)> = sql::query_as(
        "UPDATE mcp_servers m SET check_outcome = 'ok', checked_at = now() \
         FROM (SELECT id, disconnected_at FROM mcp_servers WHERE id = $1 \
               AND (check_outcome IS DISTINCT FROM 'ok' OR checked_at IS NULL \
                    OR checked_at < now() - interval '1 minute' \
                    OR link_failures > 0 OR disconnected_at IS NOT NULL) \
               FOR UPDATE) old \
         WHERE m.id = old.id \
         RETURNING old.disconnected_at, m.disconnected_at",
    )
    .bind(server_id)
    .fetch_optional(&mut *c)
    .await?;
    if let Some((before, after)) = written {
        audit::mcp_server_link_changed(
            c,
            ls_audit::Actor::Service(ls_audit::service::GATEWAY),
            org_id,
            server_id,
            before,
            after,
        )
        .await?;
    }
    Ok(())
}

/// Fewest failed calls of a run before the server is disconnected.
pub const LINK_FAILURES: i32 = 3;
/// Shortest run of failures, first to last, before the server is disconnected (seconds).
pub const LINK_SPAN_SECS: i32 = 60;
/// A failure more than this long after the last one starts a new run (seconds).
pub const LINK_GAP_SECS: i32 = 600;

/// Adds the gateway's count of failed and working calls to the server's current run of failures, and disconnects the
/// server when the run shows it cannot be reached: at least [`LINK_FAILURES`] failures over at least
/// [`LINK_SPAN_SECS`], none more than [`LINK_GAP_SECS`] after the one before, and at least half the calls counted.
/// One failure, a burst of seconds, and a server that answers most calls never disconnect it. Owners and admins are
/// told when it disconnects ([`audit::mcp_server_link_changed`]).
async fn record_link_failures(
    c: &mut PgConnection,
    org_id: Uuid,
    server_id: Uuid,
    failures: i32,
    calls: i32,
    reason: &str,
) -> Result<(), ApiError> {
    // The SET expressions read the row as it was: a run that went quiet for longer than the gap starts again.
    let counted = sql::query(
        "UPDATE mcp_servers SET \
           link_failures = CASE WHEN link_failed_at > now() - make_interval(secs => $4) \
                           THEN LEAST(link_failures::bigint + $2, 1000000000) ELSE $2 END, \
           link_calls = CASE WHEN link_failed_at > now() - make_interval(secs => $4) \
                        THEN LEAST(link_calls::bigint + $3, 2000000000) ELSE $3 END, \
           link_failing_since = CASE WHEN link_failed_at > now() - make_interval(secs => $4) \
                                THEN link_failing_since ELSE now() END, \
           link_failed_at = now() \
         WHERE id = $1",
    )
    .bind(server_id)
    .bind(failures)
    .bind(calls)
    .bind(f64::from(LINK_GAP_SECS))
    .execute(&mut *c)
    .await?;
    if counted.rows_affected() == 0 {
        return Ok(());
    }
    let disconnected: Option<OffsetDateTime> = sql::query_scalar(
        "UPDATE mcp_servers SET check_outcome = $2, checked_at = now(), disconnected_at = now() \
         WHERE id = $1 AND disconnected_at IS NULL AND link_failures >= $3 \
           AND link_failing_since <= now() - make_interval(secs => $4) \
           AND link_failures::bigint * 2 >= link_calls \
         RETURNING disconnected_at",
    )
    .bind(server_id)
    .bind(reason)
    .bind(LINK_FAILURES)
    .bind(f64::from(LINK_SPAN_SECS))
    .fetch_optional(&mut *c)
    .await?;
    if let Some(at) = disconnected {
        audit::mcp_server_link_changed(
            c,
            ls_audit::Actor::Service(ls_audit::service::GATEWAY),
            org_id,
            server_id,
            None,
            Some(at),
        )
        .await?;
    }
    Ok(())
}

/// The gateway reports the tools a server listed and gets each one's decision for the agent. A tool seen for the
/// first time is kept unreviewed; one whose description, hints or schema changed (in a way that can refuse old calls)
/// needs a new review, and until then the server's `when_tool_changes` says whose calls wait.
#[utoipa::path(
    post,
    path = "/internal/v1/gateway/mcp-servers/{server_id}/decisions",
    operation_id = "decide_mcp_tools",
    tag = "internal",
    summary = "Decide an agent's access to a server's tools (gateway only)",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
        ("server_id" = Uuid, Path, description = "Server id"),
    ),
    request_body = DecisionsRequest,
    responses(
        (status = 200, description = "OK", body = DecisionsAnswer),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn decisions(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<DecisionsRequest>,
) -> Result<Json<DecisionsAnswer>, ApiError> {
    let source = state.project_access();
    if input.tools.len() > MAX_TOOLS {
        return Err(ApiError::validation(format!(
            "`tools` holds at most {MAX_TOOLS} tools"
        )));
    }
    for t in &input.tools {
        if !seen_tool_ok(t) {
            return Err(ApiError::validation(
                "each tool needs a name of [A-Za-z0-9_.-]{1,128}, a title of at most 200 characters, a \
                 lowercase hex SHA-256, a description of at most 2000 characters with no control characters and an \
                 input schema that is an object of at most 20000 bytes",
            ));
        }
    }
    let org_id = org.org_id;
    let out = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let server = load_server(c, server_id, false).await?;
                let caller = caller_of(c, &source, org_id, input.agent_id).await?;
                let rules = eval_rules(c, &server).await?;
                let enabled = server_on(&server);
                let approvals = approvals_on(c, org_id).await?;
                let now = OffsetDateTime::now_utc();
                let listed = !input.tools.is_empty();
                let tools = record_tools(c, org_id, server_id, input.tools).await?;
                if listed {
                    // The server answered the gateway with its tools: it works.
                    record_link_ok(c, org_id, server_id).await?;
                }
                let changes = server.when_tool_changes.eval()?;
                let decides = mcp_access::ServerAccess {
                    enabled,
                    defaults: &server.default_access,
                    rules: &rules,
                    changes: &changes,
                    approvals,
                };
                let answers = tools
                    .into_iter()
                    .map(|tool| {
                        let v = decides.verdict(&caller, &tool, now);
                        answer(tool.name, v)
                    })
                    .collect();
                Ok::<_, ApiError>(DecisionsAnswer {
                    reachable: mcp_access::reachable_with(
                        &caller,
                        enabled,
                        &server.default_access,
                        &rules,
                        now,
                    ),
                    tools: answers,
                })
            })
        })
        .await?;
    Ok(Json(out))
}

/// Why an agent could not reach a server: the gateway's reasons that say the server cannot be reached, never one
/// tool's error, a refused credential or a status below 499.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LinkFailure {
    /// The host did not resolve, or the connection failed or broke.
    UpstreamUnreachable,
    /// The server took longer than the gateway waits.
    UpstreamTimeout,
    /// The server, or the proxy in front of it, answered HTTP 499 or above.
    UpstreamUnavailable,
    /// The server refused the credential Locksmith holds for it (HTTP 401 or 403): the server's own sign-in ended at
    /// its vendor (an expired or revoked token), which no agent sign-in fixes.
    UpstreamUnauthorized,
    /// The server wants an OAuth sign-in instead of the credential Locksmith holds for it.
    UpstreamOauthRequired,
}

impl LinkFailure {
    fn slug(self) -> &'static str {
        match self {
            Self::UpstreamUnreachable => "upstream_unreachable",
            Self::UpstreamTimeout => "upstream_timeout",
            Self::UpstreamUnavailable => "upstream_unavailable",
            Self::UpstreamUnauthorized => "upstream_unauthorized",
            Self::UpstreamOauthRequired => "upstream_oauth_required",
        }
    }
}

/// Most calls one report counts.
const MAX_REPORTED_CALLS: u32 = 1_000_000;

/// What the gateway counted of agents' calls to a server since its last report.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkReport {
    /// The last agent whose call was counted.
    pub agent_id: Uuid,
    /// Calls that could not reach the server.
    pub failures: u32,
    /// Calls that worked.
    pub successes: u32,
    /// Why the last failed call failed; required when `failures` is above 0.
    #[serde(default)]
    pub reason: Option<LinkFailure>,
}

/// The gateway reports how agents' calls to a server went while it fails: the calls that could not reach it and the
/// calls that worked, at most once every 30 seconds per gateway, and one last report with no failure when it works
/// again. The control plane counts a run of failures and disconnects the server, telling owners and admins at most
/// once every six hours, only when at least 3 calls failed over at least a minute, with no gap of 10 minutes, and
/// they were at least half the calls. A report with no failure ends the run and a disconnect. A report for an agent
/// without access to the server, or for a server that is off, changes nothing.
#[utoipa::path(
    post,
    path = "/internal/v1/gateway/mcp-servers/{server_id}/link-reports",
    operation_id = "report_mcp_link",
    tag = "internal",
    summary = "Report how agents' calls to a server went (gateway only)",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
        ("server_id" = Uuid, Path, description = "Server id"),
    ),
    request_body = LinkReport,
    responses(
        (status = 204, description = "Recorded, or nothing to record"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn link_report(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<LinkReport>,
) -> Result<StatusCode, ApiError> {
    let source = state.project_access();
    let calls = input.failures.saturating_add(input.successes);
    if calls == 0 || calls > MAX_REPORTED_CALLS {
        return Err(ApiError::validation(format!(
            "a report counts between 1 and {MAX_REPORTED_CALLS} calls"
        )));
    }
    let reason = match (input.failures, input.reason) {
        (0, None) => None,
        (0, Some(_)) => {
            return Err(ApiError::validation(
                "`reason` is only for a report with failures",
            ));
        }
        (_, None) => {
            return Err(ApiError::validation(
                "a report with failures needs its `reason`",
            ));
        }
        (_, Some(r)) => Some(r),
    };
    let org_id = org.org_id;
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let server = load_server(c, server_id, false).await?;
                let enabled = server_on(&server);
                if !enabled {
                    return Ok::<_, ApiError>(());
                }
                let caller = caller_of(c, &source, org_id, input.agent_id).await?;
                let rules = eval_rules(c, &server).await?;
                let now = OffsetDateTime::now_utc();
                if !mcp_access::reachable_with(
                    &caller,
                    enabled,
                    &server.default_access,
                    &rules,
                    now,
                ) {
                    return Ok(());
                }
                match reason {
                    None => record_link_ok(c, org_id, server_id).await,
                    Some(reason) => {
                        // Both fit: `calls` is at most MAX_REPORTED_CALLS.
                        let failures = i32::try_from(input.failures).unwrap_or(i32::MAX);
                        let calls = i32::try_from(calls).unwrap_or(i32::MAX);
                        record_link_failures(c, org_id, server_id, failures, calls, reason.slug())
                            .await
                    }
                }
            })
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// How long after it was written the gateway may read a check: it reads it at once.
const CHECK_WINDOW_SECS: i64 = 60;

/// The MCP server an owner or admin is connecting, for the gateway to try before it is saved. Ids, the address and
/// the header shape only: never the secret.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpServerCheck {
    pub check_id: Uuid,
    pub url: String,
    #[schema(required = true)]
    pub secret_id: Option<Uuid>,
    #[schema(required = true)]
    pub version: Option<u32>,
    #[schema(required = true)]
    pub header: Option<String>,
    /// Holds `{secret}` once; never the secret.
    #[schema(required = true)]
    pub template: Option<String>,
    /// For a server whose users sign in with OAuth: the sign-in to try it with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oauth: Option<mcp_oauth::McpAccountSignIn>,
}

#[utoipa::path(
    get,
    path = "/internal/v1/mcp-checks/{check_id}",
    operation_id = "get_mcp_server_check",
    tag = "internal",
    summary = "An MCP server about to be connected, for the gateway to try first (gateway only)",
    params(
        ("check_id" = Uuid, Path, description = "Check id"),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    responses(
        (status = 200, description = "The address and credential shape to try", body = McpServerCheck),
        (status = 404, description = "No such check waiting in this org"),
    ),
    security(("service_token" = []))
)]
pub async fn check_spec(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(check_id): ApiPath<Uuid>,
) -> Result<Json<McpServerCheck>, ApiError> {
    let org_id = org.org_id;
    let spec = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                // Served once: the read marks the check running, so a second read (or a replay of the gateway's
                // call) finds nothing.
                let row = sql::query(
                    "UPDATE mcp_server_checks SET outcome = 'running' \
                     WHERE id = $1 AND org_id = $2 AND outcome IS NULL \
                       AND created_at > now() - make_interval(secs => $3) \
                     RETURNING url, auth, secret_id, header, template, oauth_credential_id, oauth_account_id, \
                       COALESCE(secret_version, (SELECT max(v.version) FROM secret_versions v \
                         WHERE v.org_id = mcp_server_checks.org_id \
                           AND v.secret_id = mcp_server_checks.secret_id)) AS secret_version",
                )
                .bind(check_id)
                .bind(org_id)
                .bind(CHECK_WINDOW_SECS as f64)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let auth: String = row.try_get("auth")?;
                let secret_id: Option<Uuid> = row.try_get("secret_id")?;
                // A secret deleted since the check was written: nothing to try.
                if auth == ServerAuth::SecretHeader.as_str() && secret_id.is_none() {
                    return Err(ApiError::not_found());
                }
                let version: Option<i32> = row.try_get("secret_version")?;
                Ok::<_, ApiError>(McpServerCheck {
                    check_id,
                    url: row.try_get("url")?,
                    secret_id,
                    version: version.and_then(|v| u32::try_from(v).ok()),
                    header: row.try_get("header")?,
                    template: row.try_get("template")?,
                    oauth: match row.try_get::<Option<Uuid>, _>("oauth_credential_id")? {
                        Some(id) => Some(
                            mcp_oauth::check_sign_in(c, id, row.try_get("oauth_account_id")?).await?,
                        ),
                        None => None,
                    },
                })
            })
        })
        .await?;
    tracing::info!(check_id = %check_id, "mcp server check served");
    Ok(Json(spec))
}

/// The gateway's document entry for each server that serves: what to connect to and which secret to send.
pub(crate) async fn upstreams(c: &mut PgConnection) -> Result<Vec<serde_json::Value>, ApiError> {
    let rows = sql::query(concat!(
        "SELECT ",
        server_columns!(),
        ", COALESCE(secret_version, (SELECT max(v.version) FROM secret_versions v \
             WHERE v.org_id = mcp_servers.org_id AND v.secret_id = mcp_servers.secret_id)) AS sent_version \
         FROM mcp_servers WHERE enabled ORDER BY slug LIMIT $1"
    ))
    .bind(MAX_SERVERS)
    .fetch_all(c)
    .await?;
    let mut out = Vec::new();
    for r in &rows {
        let s = server_from_row(r)?;
        if !server_on(&s) {
            continue;
        }
        let version: Option<i32> = r.try_get("sent_version")?;
        let mut entry = serde_json::json!({
            "name": s.slug,
            "server_id": s.id,
            "url": s.url,
            "require_secret_grant": s.require_secret_grant,
        });
        if let (Some(fields), Some(secret_id)) = (entry.as_object_mut(), s.secret_id) {
            fields.insert("secret_id".into(), secret_id.to_string().into());
            fields.insert("version".into(), version.unwrap_or(1).into());
            fields.insert("header".into(), s.header.unwrap_or_default().into());
            fields.insert("template".into(), s.template.unwrap_or_default().into());
        }
        if let Some(fields) = entry.as_object_mut() {
            // Left out for every other server: a gateway of an older version refuses a field it does not know.
            if s.auth == ServerAuth::Oauth {
                fields.insert("oauth".into(), true.into());
            }
            fields.insert(
                "user_input".into(),
                serde_json::json!({
                    "forms": s.user_input.forms,
                    "links": s.user_input.links,
                    "link_domains": s.user_input.link_domains,
                    "dynamic_skills": s.user_input.dynamic_skills,
                }),
            );
        }
        out.push(entry);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------------------------
// Access across servers: what an agent reaches on every server, a map of agents by servers, and the rules that
// name a project or the caller.

/// Most agents one map lists; `truncated` says there were more.
const MAX_MAP_AGENTS: i64 = 200;

/// Every server's tools and rules, read once for the views that span servers.
struct Everything {
    servers: Vec<McpServer>,
    rules: std::collections::BTreeMap<Uuid, Vec<mcp_access::Rule>>,
    changes: std::collections::BTreeMap<Uuid, mcp_access::ChangePolicy>,
    tools: std::collections::BTreeMap<Uuid, Vec<mcp_access::StoredTool>>,
    /// The plan approves calls one by one ([`approvals_on`]).
    approvals: bool,
}

async fn everything(c: &mut PgConnection, org_id: Uuid) -> Result<Everything, ApiError> {
    let rows = sql::query(concat!(
        "SELECT ",
        server_columns!(),
        " FROM mcp_servers ORDER BY slug LIMIT $1"
    ))
    .bind(MAX_SERVERS)
    .fetch_all(&mut *c)
    .await?;
    let servers = rows
        .iter()
        .map(server_from_row)
        .collect::<Result<Vec<_>, _>>()?;
    let ceilings: std::collections::BTreeMap<Uuid, GrantMax> = servers
        .iter()
        .map(|s| (s.id, s.project_grant_max))
        .collect();
    let mut rules: std::collections::BTreeMap<Uuid, Vec<mcp_access::Rule>> =
        std::collections::BTreeMap::new();
    let rows = sql::query(concat!(
        "SELECT ",
        rule_columns!(),
        " FROM mcp_access_rules WHERE request_id IS NULL OR expires_at > now() \
         ORDER BY request_id IS NOT NULL, server_id, created_at, id LIMIT $1"
    ))
    .bind(MAX_SERVERS * MAX_RULES + MAX_REQUESTED)
    .fetch_all(&mut *c)
    .await?;
    for r in &rows {
        let server: Uuid = r.try_get("server_id")?;
        if let Some(ceiling) = ceilings.get(&server) {
            rules
                .entry(server)
                .or_default()
                .push(eval_rule(r, *ceiling)?);
        }
    }
    let changes = servers
        .iter()
        .map(|s| Ok::<_, ApiError>((s.id, s.when_tool_changes.eval()?)))
        .collect::<Result<_, _>>()?;
    let mut tools: std::collections::BTreeMap<Uuid, Vec<mcp_access::StoredTool>> =
        std::collections::BTreeMap::new();
    let rows = sql::query(concat!(
        "SELECT server_id, ",
        stored_tool_columns!(),
        " FROM mcp_server_tools ORDER BY server_id, name LIMIT $1"
    ))
    .bind(MAX_SERVERS * MAX_TOOLS as i64)
    .fetch_all(&mut *c)
    .await?;
    for r in &rows {
        tools
            .entry(r.try_get("server_id")?)
            .or_default()
            .push(stored_tool(r)?);
    }
    Ok(Everything {
        servers,
        rules,
        changes,
        tools,
        approvals: approvals_on(c, org_id).await?,
    })
}

impl Everything {
    /// The agent's reach and decisions on one server.
    fn decide(
        &self,
        caller: &mcp_access::Caller,
        server: &McpServer,
        now: OffsetDateTime,
    ) -> (bool, Vec<(String, mcp_access::Verdict)>) {
        let rules = self.rules.get(&server.id).map(Vec::as_slice).unwrap_or(&[]);
        let on = server_on(server);
        let holds_all = mcp_access::ChangePolicy::default();
        let decides = mcp_access::ServerAccess {
            enabled: on,
            defaults: &server.default_access,
            rules,
            changes: self.changes.get(&server.id).unwrap_or(&holds_all),
            approvals: self.approvals,
        };
        let tools = self
            .tools
            .get(&server.id)
            .map(|ts| {
                ts.iter()
                    .map(|t| (t.name.clone(), decides.verdict(caller, t, now)))
                    .collect()
            })
            .unwrap_or_default();
        (
            mcp_access::reachable_with(caller, on, &server.default_access, rules, now),
            tools,
        )
    }
}

/// Whether the caller may look at this agent's access: a workspace manager, one of the agent's own people, or
/// someone with a role on a project the agent works in. Anyone else gets `404`, as for an agent that is not there.
async fn may_see_agent(
    c: &mut PgConnection,
    org: &OrgBinding,
    access: &Access,
    agent_id: Uuid,
    caller: &mcp_access::Caller,
) -> Result<(), ApiError> {
    if org.has(Permission::AgentsView) {
        return Ok(());
    }
    let people = crate::agent_rights::agent_people(c, agent_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if crate::agent_rights::owns(org, &people) {
        return Ok(());
    }
    let scope = access.scope(c).await?;
    if caller.projects.iter().any(|p| scope.role_on(*p).is_some()) {
        return Ok(());
    }
    Err(ApiError::not_found())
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

/// One server, as the views that span servers name it.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpServerRef {
    pub server_id: Uuid,
    pub slug: String,
    pub display_name: String,
    /// The catalog entry, whose logo the console knows; `null` for a custom server.
    #[schema(required = true)]
    pub catalog_key: Option<String>,
    /// A custom server's uploaded logo.
    #[schema(required = true)]
    pub icon: Option<String>,
    /// On, and holding its secret when it needs one.
    pub serving: bool,
}

impl McpServerRef {
    fn of(s: &McpServer) -> Self {
        Self {
            server_id: s.id,
            slug: s.slug.clone(),
            display_name: s.display_name.clone(),
            catalog_key: s.catalog_key.clone(),
            icon: s.icon.clone(),
            serving: server_on(s),
        }
    }
}

/// What an agent gets on one server.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpServerAccess {
    pub server: McpServerRef,
    /// Whether the agent sees the server at all.
    pub reachable: bool,
    pub tools: Vec<ToolAnswer>,
}

/// What an agent gets on every server, by slug.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentMcpAccess {
    pub agent_id: Uuid,
    pub servers: Vec<McpServerAccess>,
}

/// One agent's access on every MCP server. Owners and admins see any agent; anyone else sees their own agents and
/// the agents of the projects they have a role on.
#[utoipa::path(
    get,
    path = "/v1/mcp-access/agents/{agent_id}",
    operation_id = "get_agent_mcp_access",
    tag = "mcp",
    summary = "What an agent gets on every MCP server",
    params(("agent_id" = String, Path, description = "Agent id")),
    responses(
        (status = 200, description = "By server slug", body = AgentMcpAccess),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn agent_access(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(agent_id): ApiPath<Uuid>,
) -> Result<Json<AgentMcpAccess>, ApiError> {
    let source = state.project_access();
    let access = state.access(org);
    let out = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let caller = match caller_of(c, &source, org.org_id, agent_id).await {
                    Ok(caller) => caller,
                    Err(_) => return Err(ApiError::not_found()),
                };
                may_see_agent(c, &org, &access, agent_id, &caller).await?;
                let all = everything(c, org.org_id).await?;
                let now = OffsetDateTime::now_utc();
                let servers = all
                    .servers
                    .iter()
                    .map(|s| {
                        let (reachable, tools) = all.decide(&caller, s, now);
                        McpServerAccess {
                            server: McpServerRef::of(s),
                            reachable,
                            tools: tools.into_iter().map(|(n, d)| answer(n, d)).collect(),
                        }
                    })
                    .collect();
                Ok::<_, ApiError>(AgentMcpAccess { agent_id, servers })
            })
        })
        .await?;
    Ok(Json(out))
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct MapQuery {
    /// Only the agents that work in this project (the caller needs a role on it).
    pub project_id: Option<Uuid>,
    /// Only the caller's own agents.
    pub mine: Option<bool>,
}

/// An agent on the map.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpMapAgent {
    pub agent_id: Uuid,
    pub name: String,
    /// The person who connected it; `null` for an agent identity.
    #[schema(required = true)]
    pub person_id: Option<Uuid>,
}

/// What one agent gets on one server, counted by tool.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpMapCell {
    pub agent_id: Uuid,
    pub server_id: Uuid,
    pub reachable: bool,
    /// Tools the agent calls freely.
    pub allow: u32,
    /// Tools each call of which waits for a person.
    pub approve: u32,
    /// Tools the agent does not see.
    pub hidden: u32,
}

/// Agents by servers: a cell for every pair.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpAccessMap {
    pub servers: Vec<McpServerRef>,
    pub agents: Vec<McpMapAgent>,
    pub cells: Vec<McpMapCell>,
    /// More agents matched than the map lists (200).
    pub truncated: bool,
}

/// The agents `q` names, by name, one more than the map lists.
async fn map_agents(
    c: &mut PgConnection,
    org: &OrgBinding,
    access: &Access,
    source: &Arc<dyn ProjectAccessSource>,
    q: &MapQuery,
) -> Result<Vec<(Uuid, String, Option<Uuid>)>, ApiError> {
    macro_rules! agents_where {
        ($w:literal) => {
            concat!(
                "SELECT a.id, a.name, p.connected_by FROM agents a \
                 LEFT JOIN agent_profiles p ON p.org_id = a.org_id AND p.agent_id = a.id ",
                $w
            )
        };
    }
    let mine = q.mine.unwrap_or(false);
    let rows: Vec<(Uuid, String, Option<Uuid>)> = match (q.project_id, mine) {
        (Some(_), true) => {
            return Err(ApiError::validation(
                "give `project_id` or `mine`, not both",
            ));
        }
        (None, true) => {
            let me = org
                .user
                .ok_or_else(|| ApiError::validation("`mine` needs a signed-in person"))?;
            sql::query_as(agents_where!(
                "WHERE a.created_by = $1 OR p.connected_by = $1 \
                   OR EXISTS (SELECT 1 FROM agent_oauth_codes o WHERE o.agent_id = a.id AND o.created_by = $1) \
                 ORDER BY a.name LIMIT $2"
            ))
            .bind(me)
            .bind(MAX_MAP_AGENTS + 1)
            .fetch_all(&mut *c)
            .await?
        }
        (Some(project), false) => {
            if !org.has(Permission::AgentsView) {
                access
                    .scope(c)
                    .await?
                    .require(project, crate::project_access::ProjectRole::Viewer)?;
            }
            let ended = policy::ended_with_giver(
                c,
                source,
                org.org_id,
                policy::Passed {
                    agents: None,
                    keys: Some(&[]),
                },
            )
            .await?;
            sql::query_as(agents_where!(
                "WHERE EXISTS (SELECT 1 FROM agent_grants g WHERE g.secret_id IS NULL AND g.agent_id = a.id \
                     AND g.project_id = $1 AND g.id <> ALL($3) AND (g.expires_at IS NULL OR g.expires_at > now())) \
                   OR EXISTS (SELECT 1 FROM project_members m WHERE m.project_id = $1 \
                     AND (m.user_id = p.connected_by OR m.group_id IN \
                       (SELECT gm.group_id FROM group_members gm WHERE gm.user_id = p.connected_by))) \
                 ORDER BY a.name LIMIT $2"
            ))
            .bind(project)
            .bind(MAX_MAP_AGENTS + 1)
            .bind(&ended)
            .fetch_all(&mut *c)
            .await?
        }
        (None, false) => {
            org.require(Permission::AgentsView)?;
            sql::query_as(agents_where!("ORDER BY a.name LIMIT $1"))
                .bind(MAX_MAP_AGENTS + 1)
                .fetch_all(&mut *c)
                .await?
        }
    };
    Ok(rows)
}

/// A map of agents by MCP servers: how many tools each agent calls freely, after approval, or not at all. With no
/// filter it lists every agent, for owners and admins; `project_id` lists a project's agents for anyone with a role
/// on it; `mine` lists the caller's own agents.
#[utoipa::path(
    get,
    path = "/v1/mcp-access/map",
    operation_id = "get_mcp_access_map",
    tag = "mcp",
    summary = "Agents by MCP servers",
    params(MapQuery),
    responses(
        (status = 200, description = "Agents by name, servers by slug", body = McpAccessMap),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn access_map(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(q): ApiQuery<MapQuery>,
) -> Result<Json<McpAccessMap>, ApiError> {
    let source = state.project_access();
    let access = state.access(org);
    let out = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut agents = map_agents(c, &org, &access, &source, &q).await?;
                let truncated = agents.len() as i64 > MAX_MAP_AGENTS;
                agents.truncate(MAX_MAP_AGENTS as usize);
                let all = everything(c, org.org_id).await?;
                let now = OffsetDateTime::now_utc();
                let mut cells = Vec::with_capacity(agents.len() * all.servers.len());
                let ids: Vec<Uuid> = agents.iter().map(|(id, _, _)| *id).collect();
                let callers = callers_of(c, &source, org.org_id, &ids).await?;
                for (agent_id, _, _) in &agents {
                    let caller = callers
                        .get(agent_id)
                        .cloned()
                        .ok_or_else(ApiError::not_found)?;
                    for s in &all.servers {
                        let (reachable, tools) = all.decide(&caller, s, now);
                        let mut cell = McpMapCell {
                            agent_id: *agent_id,
                            server_id: s.id,
                            reachable,
                            allow: 0,
                            approve: 0,
                            hidden: 0,
                        };
                        for (_, d) in &tools {
                            match d.decision {
                                mcp_access::Decision::Allow { .. } => cell.allow += 1,
                                mcp_access::Decision::Approve { .. } => cell.approve += 1,
                                mcp_access::Decision::Hide { .. } => cell.hidden += 1,
                            }
                        }
                        cells.push(cell);
                    }
                }
                Ok::<_, ApiError>(McpAccessMap {
                    servers: all.servers.iter().map(McpServerRef::of).collect(),
                    agents: agents
                        .into_iter()
                        .map(|(agent_id, name, person_id)| McpMapAgent {
                            agent_id,
                            name,
                            person_id,
                        })
                        .collect(),
                    cells,
                    truncated,
                })
            })
        })
        .await?;
    Ok(Json(out))
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RulesQuery {
    /// The rules whose subject is this project (the caller needs a role on it).
    pub project_id: Option<Uuid>,
    /// The rules that name the caller, a group they are in, or one of their own agents.
    pub mine: Option<bool>,
}

/// Rules on every server that name one project, or the caller. One of `project_id` and `mine` is needed.
#[utoipa::path(
    get,
    path = "/v1/mcp-rules",
    operation_id = "list_mcp_rules_across_servers",
    tag = "mcp",
    summary = "Rules that name a project or the caller, on every server",
    params(RulesQuery),
    responses(
        (status = 200, description = "Oldest first", body = McpRuleList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn rules_across(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(q): ApiQuery<RulesQuery>,
) -> Result<Json<McpRuleList>, ApiError> {
    let access = state.access(org);
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows = match (q.project_id, q.mine.unwrap_or(false)) {
                    (Some(project), false) => {
                        if !org.has(Permission::AgentsView) {
                            access.scope(c).await?.require(
                                project,
                                crate::project_access::ProjectRole::Viewer,
                            )?;
                        }
                        sql::query(concat!(
                            "SELECT ",
                            rule_columns!(),
                            " FROM mcp_access_rules WHERE project_id = $1 ORDER BY created_at, id LIMIT $2"
                        ))
                        .bind(project)
                        .bind(MAX_RULES)
                        .fetch_all(&mut *c)
                        .await?
                    }
                    (None, true) => {
                        let me = org.user.ok_or_else(|| {
                            ApiError::validation("`mine` needs a signed-in person")
                        })?;
                        sql::query(concat!(
                            "SELECT ",
                            rule_columns!(),
                            " FROM mcp_access_rules WHERE (user_id = $1 \
                               OR group_id IN (SELECT group_id FROM group_members WHERE user_id = $1) \
                               OR agent_id IN (SELECT a.id FROM agents a \
                                 LEFT JOIN agent_profiles p ON p.org_id = a.org_id AND p.agent_id = a.id \
                                 WHERE a.created_by = $1 OR p.connected_by = $1)) \
                               AND (request_id IS NULL OR expires_at > now()) \
                             ORDER BY request_id IS NOT NULL, created_at, id LIMIT $2"
                        ))
                        .bind(me)
                        .bind(MAX_RULES)
                        .fetch_all(&mut *c)
                        .await?
                    }
                    _ => {
                        return Err(ApiError::validation(
                            "give one of `project_id` and `mine`",
                        ));
                    }
                };
                rows.iter()
                    .map(rule_from_row)
                    .collect::<Result<Vec<_>, _>>()
            })
        })
        .await?;
    Ok(Json(McpRuleList { items }))
}

pub(crate) mod held;
