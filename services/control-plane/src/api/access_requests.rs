//! Asking for access (migrations 0198, 0199): a user asks for themselves, or an agent asks, for up to ten secrets of
//! one environment, for the whole environment, or for the tools of an MCP server up to a risk, with a reason and an end.
//!
//! - An agent's request goes to its own user first. One who may use it themselves says yes, and the agent never reaches
//!   more than they do; one who may not sends it on.
//! - What is sent on, a user's own request and that of an agent with no user are answered by whoever may give the
//!   access by hand ([`policy::manages_production`]): the project's admins, the workspace's owners and admins. Never by
//!   the user it is for. Who may answer is worked out every time and never stored.
//! - A yes writes grants that carry the request's id: beside what the user or agent has already, for exactly what was
//!   asked, for as long as was asked or less. They end by themselves.
//! - For an MCP server its stewards and the workspace's owners and admins answer, and a yes writes an access rule
//!   ([`crate::mcp_access`], read last) in place of grants. An agent names a server and hears the same whether or not
//!   the workspace has one like that; its user sees which it is.
//! - Where the build knows who a user reports to ([`ProjectAccessSource::manager_of`]), their manager may answer too, for
//!   what the manager may use themselves outside production ([`Me::gives_as_manager`]), and is asked first
//!   ([`ask_first`]). With no manager, or one who may not give it, the others are asked at once; otherwise when the
//!   manager has not answered for [`OTHERS_AFTER`] or leaves ([`ask_others_due`]).
//!
//! Who is told that a request waits comes from the database (`access_request_approvers`), which has to agree with
//! [`Me::stand`].

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use ls_audit::{Actor, Code};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::agent_approvals::{fresh_code, note_of};
use super::agent_reach;
use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::mcp_servers::{self, AskedFor, RuleRisk};
use super::responses::{CreateErrors, InternalWriteErrors, ListErrors, ReadErrors, WriteErrors};
use super::{Page, PageParams, Paged, created, utc};
use crate::agent_rights;
use crate::app::AppState;
use crate::audit::{self, AccessGrantFacts, AccessRequestFacts};
use crate::auth::{HumanSession, OrgBinding, ServiceOrgBinding};
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, Row};
use crate::policy::{self, SecretFacts};
use crate::problem::{ApiError, Kind as Problem};
use crate::project_access::{Access, Caller, ProjectAccessSource, Reach};
use crate::public_id::Kind as PublicKind;

/// The most secrets one request names.
const MAX_SECRETS: usize = 10;
/// The shortest access: less is over before the agent has used it.
const MIN_MINUTES: i32 = 5;
/// The longest access outside production: 30 days.
const MAX_MINUTES: i32 = 30 * 24 * 60;
/// The longest access in production, and to an MCP server's tools that delete: a day.
const MAX_PRODUCTION_MINUTES: i32 = 24 * 60;
/// The most requests of one agent, and of one user, that wait at a time.
const MAX_OPEN_AGENT: i64 = 5;
const MAX_OPEN_USER: i64 = 20;
/// How long a no stands: the same request is refused until then.
const DENIED_FOR: &str = "1 hour";
/// How long a request waits for an answer: an agent's a day, a user's a week.
const AGENT_WAITS: &str = "24 hours";
const USER_WAITS: &str = "7 days";
/// How long a manager who was asked first has before the others are asked too.
const OTHERS_AFTER: &str = "4 hours";
/// The most waiting requests of a manager's reports that one list looks at.
const MAX_OF_REPORTS: i64 = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessRequestState {
    /// An agent asked, and its user has not answered: they approve it when they may use it themselves, or send it on.
    Draft,
    /// Waits for whoever may give the access.
    Open,
    /// Approved, and in use until `ends_at`.
    Active,
    /// Approved, and over: at `ends_at`, or before it at `ended_at`.
    Ended,
    Denied,
    /// Taken back by the user it is for, or closed because they left the workspace.
    Withdrawn,
    /// Nobody answered in time.
    Expired,
}

impl AccessRequestState {
    fn read(r: &sql::PgRow) -> sql::Result<Self> {
        let now = OffsetDateTime::now_utc();
        Ok(match r.try_get::<&str, _>("state")? {
            "draft" | "open" if r.try_get::<OffsetDateTime, _>("closes_at")? <= now => {
                Self::Expired
            }
            "draft" => Self::Draft,
            "open" => Self::Open,
            "approved" => {
                let ends: OffsetDateTime = r.try_get("ends_at")?;
                let ended: Option<OffsetDateTime> = r.try_get("ended_at")?;
                if ended.is_some() || ends <= now {
                    Self::Ended
                } else {
                    Self::Active
                }
            }
            "denied" => Self::Denied,
            "withdrawn" => Self::Withdrawn,
            "expired" => Self::Expired,
            _ => {
                return Err(sql::Error::Decode(
                    "unknown state of an access request".into(),
                ));
            }
        })
    }

    fn waits(self) -> bool {
        matches!(self, Self::Draft | Self::Open)
    }
}

/// One of the secrets asked for.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RequestedSecret {
    pub id: Uuid,
    /// Its name when it was asked for.
    pub name: String,
}

/// The MCP server asked for.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RequestedServer {
    /// Unset when the workspace has no server like the one the agent named: there is nothing to approve.
    pub id: Option<Uuid>,
    /// Its name now, or what the agent called it.
    pub name: String,
    /// The catalog entry, whose logo the console knows; unset for a custom server.
    pub catalog_key: Option<String>,
    /// A custom server's uploaded logo.
    pub icon: Option<String>,
    /// The tools asked for: every reviewed one up to this risk.
    pub risk_max: RuleRisk,
    /// How many tools a yes opens beyond what everyone like them has. Only while the request waits.
    pub opens: Option<i32>,
    /// How many tools stay closed after a yes. Only while the request waits.
    pub stays_closed: Option<i32>,
}

/// An ask for access, and what became of it.
#[derive(Debug, Serialize, ToSchema)]
pub struct AccessRequest {
    pub id: Uuid,
    pub state: AccessRequestState,
    /// Where the secrets are; unset for an MCP server.
    pub project_id: Option<Uuid>,
    pub project_name: Option<String>,
    pub environment_id: Option<Uuid>,
    pub environment_name: Option<String>,
    /// The environment is production now.
    pub production: bool,
    /// The MCP server asked for, in place of secrets.
    pub server: Option<RequestedServer>,
    /// Approving it takes a fresh two-factor code and gives a day at most: production, or tools that delete.
    pub needs_code: bool,
    /// The secrets asked for; none for every secret of the environment, new ones included, or for an MCP server.
    pub items: Vec<RequestedSecret>,
    /// Also writes new versions; otherwise use only.
    pub can_change: bool,
    /// How long it is asked for.
    pub minutes: i32,
    /// Why, in the words of the user or agent that asked.
    pub reason: String,
    /// The user it is for (public id), or whose agent asked. Unset for an agent that belongs to no user.
    pub user_id: Option<String>,
    pub user_name: Option<String>,
    /// The agent that asked. The access is this agent's alone.
    pub agent_id: Option<Uuid>,
    pub agent_name: Option<String>,
    /// The request this one asks more time for.
    pub extends_id: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    /// When it closes without an answer.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub closes_at: OffsetDateTime,
    /// Public id of the user's manager, when they were asked before the others who may answer. Only while the request waits.
    pub asked_first: Option<String>,
    pub asked_first_name: Option<String>,
    /// When the others are asked too; unset when they were already. Only while the request waits.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub others_asked_at: Option<OffsetDateTime>,
    /// Public id of the user who approved or denied it.
    pub decided_by: Option<String>,
    pub decided_by_name: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub decided_at: Option<OffsetDateTime>,
    /// Why whoever approved it was allowed to: `own_agent`, `manager` (of the user it is for), `project_admin`, `steward` (of the MCP server) or `owner`.
    pub basis: Option<String>,
    /// What they wrote with the answer.
    pub note: String,
    /// When the access ends by itself.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub ends_at: Option<OffsetDateTime>,
    /// When it was ended before that.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub ended_at: Option<OffsetDateTime>,
    /// The longest the caller may approve it for, in minutes.
    pub longest_minutes: i32,
    /// Whether the caller may approve it now.
    pub can_approve: bool,
    /// Whether the caller may deny it now.
    pub can_deny: bool,
    /// Whether the caller may send it on now: it is their agent's, and they do not have the access themselves.
    pub can_send: bool,
    /// Whether the caller may take it back now.
    pub can_withdraw: bool,
    /// Whether the caller may ask for more time now.
    pub can_extend: bool,
    /// Whether the caller may end the access now.
    pub can_end: bool,
    #[serde(skip)]
    user_key: Option<Uuid>,
    #[serde(skip)]
    decided_by_key: Option<Uuid>,
    /// The caller may answer it as the manager of the user it is for, and in no other way.
    #[serde(skip)]
    as_manager: bool,
}

impl AccessRequest {
    fn facts(&self) -> AccessRequestFacts {
        AccessRequestFacts {
            request_id: self.id,
            project_id: self.project_id,
            environment_id: self.environment_id,
            server_id: self.server.as_ref().and_then(|s| s.id),
            user: self.user_key,
            agent: self.agent_id,
        }
    }

    /// Where its secrets are; `None` for an MCP server.
    fn place(&self) -> Option<(Uuid, Uuid)> {
        self.project_id.zip(self.environment_id)
    }

    /// Whom the access is for on an MCP server.
    fn asked_for(&self) -> Option<AskedFor> {
        match (self.agent_id, self.user_key) {
            (Some(agent), _) => Some(AskedFor::Agent(agent)),
            (None, Some(user)) => Some(AskedFor::User(user)),
            (None, None) => None,
        }
    }
}

macro_rules! cols {
    () => {
        "SELECT r.id, r.state, r.project_id, p.name AS project_name, r.environment_id, e.name AS environment_name, \
           coalesce(e.production, false) AS production, r.server_id, coalesce(s.display_name, r.server_name) AS \
           server_name, s.catalog_key, s.icon, r.risk_max, r.can_change, r.minutes, r.reason, r.user_id, r.agent_id, r.agent_name, r.extends_id, \
           r.created_at, r.closes_at, r.decided_by, r.decided_at, r.basis, r.decision_note, r.ends_at, r.ended_at, \
           CASE WHEN r.state = 'open' AND r.closes_at > now() THEN r.ask_others_at END AS ask_others_at, \
           CASE WHEN r.state = 'open' AND r.closes_at > now() THEN f.public_id END AS asked_first_public_id, \
           CASE WHEN r.state = 'open' AND r.closes_at > now() THEN coalesce(nullif(f.display_name, ''), f.email) END \
             AS asked_first_name, \
           u.public_id AS user_public_id, coalesce(nullif(u.display_name, ''), u.email) AS user_name, \
           d.public_id AS decided_by_public_id, coalesce(nullif(d.display_name, ''), d.email) AS decided_by_name, \
           coalesce((SELECT jsonb_agg(jsonb_build_object('id', i.secret_id, 'name', i.secret_name) \
                       ORDER BY i.secret_name, i.secret_id) \
                     FROM access_request_items i WHERE i.org_id = r.org_id AND i.request_id = r.id), '[]')::text AS items \
         FROM access_requests r \
         LEFT JOIN projects p ON p.org_id = r.org_id AND p.id = r.project_id \
         LEFT JOIN environments e ON e.org_id = r.org_id AND e.id = r.environment_id \
         LEFT JOIN mcp_servers s ON s.org_id = r.org_id AND s.id = r.server_id \
         LEFT JOIN users u ON u.id = r.user_id LEFT JOIN users d ON d.id = r.decided_by \
         LEFT JOIN users f ON f.id = r.asked_first "
    };
}

fn from_row(r: &sql::PgRow) -> sql::Result<AccessRequest> {
    let production: bool = r.try_get("production")?;
    let minutes: i32 = r.try_get("minutes")?;
    let server = match r.try_get::<Option<&str>, _>("risk_max")? {
        None => None,
        Some(risk) => Some(RequestedServer {
            id: r.try_get("server_id")?,
            name: r.try_get("server_name")?,
            catalog_key: r.try_get("catalog_key")?,
            icon: r.try_get("icon")?,
            risk_max: RuleRisk::parse(risk)
                .ok_or_else(|| sql::Error::Decode("unknown risk of an access request".into()))?,
            opens: None,
            stays_closed: None,
        }),
    };
    let needs_code = needs_code(production, server.as_ref().map(|s| s.risk_max));
    Ok(AccessRequest {
        id: r.try_get("id")?,
        state: AccessRequestState::read(r)?,
        project_id: r.try_get("project_id")?,
        project_name: r.try_get("project_name")?,
        environment_id: r.try_get("environment_id")?,
        environment_name: r.try_get("environment_name")?,
        production,
        server,
        needs_code,
        items: serde_json::from_str(r.try_get("items")?)
            .map_err(|e| sql::Error::Decode(e.into()))?,
        can_change: r.try_get("can_change")?,
        minutes,
        reason: r.try_get("reason")?,
        user_id: r.try_get("user_public_id")?,
        user_name: r.try_get("user_name")?,
        agent_id: r.try_get("agent_id")?,
        agent_name: r.try_get("agent_name")?,
        extends_id: r.try_get("extends_id")?,
        created_at: utc(r, "created_at")?,
        closes_at: utc(r, "closes_at")?,
        asked_first: r.try_get("asked_first_public_id")?,
        asked_first_name: r.try_get("asked_first_name")?,
        others_asked_at: super::agents::optional_utc(r, "ask_others_at")?,
        decided_by: r.try_get("decided_by_public_id")?,
        decided_by_name: r.try_get("decided_by_name")?,
        decided_at: super::agents::optional_utc(r, "decided_at")?,
        basis: r.try_get("basis")?,
        note: r.try_get("decision_note")?,
        ends_at: super::agents::optional_utc(r, "ends_at")?,
        ended_at: super::agents::optional_utc(r, "ended_at")?,
        longest_minutes: minutes.min(longest(needs_code)),
        can_approve: false,
        can_deny: false,
        can_send: false,
        can_withdraw: false,
        can_extend: false,
        can_end: false,
        user_key: r.try_get("user_id")?,
        decided_by_key: r.try_get("decided_by")?,
        as_manager: false,
    })
}

/// Production, and tools of an MCP server that delete, are given for a day at most and with a fresh code.
fn needs_code(production: bool, risk: Option<RuleRisk>) -> bool {
    production || risk == Some(RuleRisk::Destructive)
}

fn longest(needs_code: bool) -> i32 {
    if needs_code {
        MAX_PRODUCTION_MINUTES
    } else {
        MAX_MINUTES
    }
}

fn check_minutes(minutes: i32, longest: i32) -> Result<(), ApiError> {
    if (MIN_MINUTES..=longest).contains(&minutes) {
        return Ok(());
    }
    Err(ApiError::validation(format!(
        "`minutes` is {MIN_MINUTES} to {longest} here"
    )))
}

/// Who asks, or answers, with what they reach now.
struct Me {
    caller: Caller,
    reach: Reach,
    /// Whether they reach production, per project ([`policy::may_use`]).
    production: BTreeMap<Uuid, bool>,
    /// The MCP servers whose steward group they are in.
    stewards: Vec<Uuid>,
    /// The users who report to them.
    reports: Vec<Uuid>,
    source: Arc<dyn ProjectAccessSource>,
}

impl Me {
    async fn read(
        c: &mut PgConnection,
        access: &Access,
        source: Arc<dyn ProjectAccessSource>,
    ) -> Result<Self, ApiError> {
        let caller = access.caller();
        let stewards = sql::query_scalar(
            "SELECT s.id FROM mcp_servers s JOIN group_members m ON m.org_id = s.org_id \
               AND m.group_id = s.steward_group_id WHERE m.user_id = $1",
        )
        .bind(caller.user)
        .fetch_all(&mut *c)
        .await?;
        let reports = match caller.user {
            Some(me) => source.reports_of(c, caller.org_id, me).await?,
            None => Vec::new(),
        };
        Ok(Self {
            caller,
            reach: access.reach(c).await?,
            production: BTreeMap::new(),
            stewards,
            reports,
            source,
        })
    }

    /// Reads anew whether the user the request is for reports to them, before they answer it.
    async fn check_report(&mut self, c: &mut PgConnection, request: Uuid) -> Result<(), ApiError> {
        let user: Option<Option<Uuid>> =
            sql::query_scalar("SELECT user_id FROM access_requests WHERE id = $1")
                .bind(request)
                .fetch_optional(&mut *c)
                .await?;
        let (Some(me), Some(Some(user))) = (self.caller.user, user) else {
            return Ok(());
        };
        let source = self.source.clone();
        let manager = source.manager_of(c, self.caller.org_id, user).await?;
        self.reports.retain(|u| *u != user);
        if manager == Some(me) {
            self.reports.push(user);
        }
        Ok(())
    }

    /// Whether they set the access rules of every MCP server.
    fn runs_servers(&self) -> bool {
        self.caller.has(Permission::McpServers) || self.caller.has(Permission::McpRules)
    }

    /// Whether they set the access rules of this one, and so answer requests for it. With no id (the workspace has no
    /// such server): whether they do everywhere.
    fn runs(&self, server: Option<Uuid>) -> bool {
        self.runs_servers() || server.is_some_and(|s| self.stewards.contains(&s))
    }

    /// Whether they may open this server's tools to themselves and their own agents: as `runs`, but not with
    /// `mcp.rules` alone, as when they add a rule by hand.
    fn opens_for_own(&self, server: Uuid) -> bool {
        self.caller.has(Permission::McpServers) || self.stewards.contains(&server)
    }

    /// `user` as they are now in the workspace, whoever calls. `None` when they have left it.
    async fn user(
        c: &mut PgConnection,
        source: Arc<dyn ProjectAccessSource>,
        org_id: Uuid,
        user: Uuid,
    ) -> Result<Option<Self>, ApiError> {
        match policy::person_caller(c, org_id, user).await? {
            Some(caller) => {
                let access = Access::for_caller(source.clone(), caller);
                Ok(Some(Self::read(c, &access, source).await?))
            }
            None => Ok(None),
        }
    }

    /// Whether they have all of it already: every secret, or the whole environment when none is named.
    async fn has(
        &mut self,
        c: &mut PgConnection,
        project_id: Uuid,
        environment_id: Uuid,
        secrets: &[SecretFacts],
        change: bool,
    ) -> Result<bool, ApiError> {
        let allowed = |r: Result<(), ApiError>| match r {
            Ok(()) => Ok(true),
            Err(e) if e.is_refusal() => Ok(false),
            Err(e) => Err(e),
        };
        if secrets.is_empty() {
            if !change
                && self
                    .reach
                    .granted_environment(project_id, environment_id)
                    .is_some()
            {
                return Ok(true);
            }
            let writes = allowed(
                policy::check_environment_write(
                    c,
                    &self.caller,
                    &self.reach,
                    project_id,
                    environment_id,
                    false,
                )
                .await,
            )?;
            if !writes {
                return Ok(false);
            }
            // Its restricted secrets are for fewer users than the rest of it.
            let restricted: Vec<Uuid> = sql::query_scalar(
                "SELECT id FROM secrets WHERE project_id = $1 AND environment_id = $2 AND restricted",
            )
            .bind(project_id)
            .bind(environment_id)
            .fetch_all(&mut *c)
            .await?;
            for (f, _) in facts_of(c, project_id, environment_id, &restricted).await? {
                let has = if change {
                    allowed(policy::check_write(c, &self.caller, &self.reach, &f).await)?
                } else {
                    policy::may_use(c, &self.caller, &self.reach, &f, &mut self.production).await?
                };
                if !has {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        for f in secrets {
            let has = if change {
                allowed(policy::check_write(c, &self.caller, &self.reach, f).await)?
            } else {
                policy::may_use(c, &self.caller, &self.reach, f, &mut self.production).await?
            };
            if !has {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn manages(&self, project_id: Uuid) -> bool {
        policy::manages_production(&self.caller, &self.reach.scope, project_id)
    }

    /// Whether they may give what the request asks for.
    fn may_give(&self, r: &AccessRequest) -> bool {
        match (&r.server, r.project_id) {
            (Some(server), _) => self.runs(server.id),
            (None, Some(project)) => self.manages(project),
            (None, None) => false,
        }
    }

    /// Whether the request waits for them as the manager of the user it is for: they may give what they may use
    /// themselves by a role or a lasting grant, and never production, a restricted secret or tools that delete. Those
    /// take whoever may give them to anyone ([`Self::may_give`]).
    async fn gives_as_manager(
        &self,
        c: &mut PgConnection,
        r: &AccessRequest,
    ) -> Result<bool, ApiError> {
        let (Some(me), Some(user)) = (self.caller.user, r.user_key) else {
            return Ok(false);
        };
        if user == me
            || r.state != AccessRequestState::Open
            || r.needs_code
            || !self.reports.contains(&user)
        {
            return Ok(false);
        }
        if let Some(asked) = &r.server {
            let (Some(id), Some(who)) = (asked.id, r.asked_for()) else {
                return Ok(false);
            };
            let server = mcp_servers::load_server(c, id, false).await?;
            return mcp_servers::has_what_it_opens(
                c,
                &self.source,
                self.caller.org_id,
                &server,
                me,
                who,
                asked.risk_max,
            )
            .await;
        }
        let Some((project, environment)) = r.place() else {
            return Ok(false);
        };
        let facts = still_there(c, r).await?;
        if facts.len() != r.items.len() || facts.iter().any(|f| f.restricted || f.production) {
            return Ok(false);
        }
        if facts.is_empty() {
            let restricted: bool = sql::query_scalar(
                "SELECT restricted OR EXISTS (SELECT 1 FROM secrets s WHERE s.environment_id = e.id AND s.restricted) \
                 FROM environments e WHERE e.id = $1",
            )
            .bind(environment)
            .fetch_one(&mut *c)
            .await?;
            if restricted {
                return Ok(false);
            }
        }
        let access = Access::for_caller(self.source.clone(), self.caller);
        let mut lasting = Self {
            caller: self.caller,
            reach: access.lasting_reach(c).await?,
            production: BTreeMap::new(),
            stewards: Vec::new(),
            reports: Vec::new(),
            source: self.source.clone(),
        };
        lasting
            .has(c, project, environment, &facts, r.can_change)
            .await
    }

    /// The requests that wait for them as a manager.
    async fn waits_as_manager(&self, c: &mut PgConnection) -> Result<Vec<Uuid>, ApiError> {
        if self.reports.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sql::query(concat!(
            cols!(),
            "WHERE r.state = 'open' AND r.closes_at > now() AND r.user_id = ANY($1) ORDER BY r.id DESC LIMIT $2"
        ))
        .bind(&self.reports)
        .bind(MAX_OF_REPORTS)
        .fetch_all(&mut *c)
        .await?;
        let mut out = Vec::new();
        for row in &rows {
            let r = from_row(row)?;
            if self.gives_as_manager(c, &r).await? {
                out.push(r.id);
            }
        }
        Ok(out)
    }

    /// Whether they have what their agent asks for, so their own yes is enough. For an MCP server: whether they could
    /// open it to the agent by hand.
    async fn has_all_of(
        &mut self,
        c: &mut PgConnection,
        r: &AccessRequest,
    ) -> Result<bool, ApiError> {
        if let Some(server) = &r.server {
            return Ok(server.id.is_some_and(|s| self.opens_for_own(s)));
        }
        let Some((project, environment)) = r.place() else {
            return Ok(false);
        };
        let facts = still_there(c, r).await?;
        Ok(facts.len() == r.items.len()
            && self
                .has(c, project, environment, &facts, r.can_change)
                .await?)
    }

    /// Whether a yes would open an MCP server to an agent the caller stands behind, which `mcp.rules` alone does not
    /// allow: as when they add a rule by hand. An agent of their own as a user is `mine`, and never comes here.
    async fn gives_to_own(
        &self,
        c: &mut PgConnection,
        r: &AccessRequest,
    ) -> Result<bool, ApiError> {
        let (Some(server), Some(agent)) = (r.server.as_ref().and_then(|s| s.id), r.agent_id) else {
            return Ok(false);
        };
        if self.opens_for_own(server) {
            return Ok(false);
        }
        let people = agent_rights::agent_people(c, agent).await?;
        Ok(people.is_none_or(|p| {
            self.caller.user.is_some_and(|me| p.includes(me))
                || (p.person.is_none() && self.caller.has(Permission::AgentsManage))
        }))
    }

    /// Fills in what a yes would open on the MCP server, while the request waits, and answers whether that is anything.
    async fn count_tools(
        &self,
        c: &mut PgConnection,
        r: &mut AccessRequest,
    ) -> Result<bool, ApiError> {
        let who = r.asked_for();
        let Some(asked) = r.server.as_mut().filter(|_| r.state.waits()) else {
            return Ok(true);
        };
        let (Some(id), Some(who)) = (asked.id, who) else {
            return Ok(false);
        };
        let server = mcp_servers::load_server(c, id, false).await?;
        let would = mcp_servers::would_open(
            c,
            &self.source,
            self.caller.org_id,
            &server,
            who,
            asked.risk_max,
        )
        .await?;
        asked.opens = Some(would.opens);
        asked.stays_closed = Some(would.closed);
        Ok(would.opens > 0)
    }

    /// Fills in what the caller may do with the request.
    async fn stand(&mut self, c: &mut PgConnection, r: &mut AccessRequest) -> Result<(), ApiError> {
        let mine = self.caller.user.is_some() && self.caller.user == r.user_key;
        let gives_any = !mine && self.may_give(r);
        r.as_manager = !gives_any && self.gives_as_manager(c, r).await?;
        let answers = gives_any || r.as_manager;
        let own_agent = mine && r.agent_id.is_some();
        // Asked only of what waits for them: a decided request needs no look at their access.
        let has = own_agent && r.state.waits() && self.has_all_of(c, r).await?;
        // A yes that would open nothing is no answer to an agent that waits for it.
        let gives = self.count_tools(c, r).await?;
        let open = r.state == AccessRequestState::Open;
        let draft = r.state == AccessRequestState::Draft;
        let active = r.state == AccessRequestState::Active;
        let to_own = answers && open && self.gives_to_own(c, r).await?;
        r.can_approve = gives && (has || (answers && open && !to_own));
        r.can_deny = (own_agent && draft) || (answers && open);
        r.can_send = gives && own_agent && draft && !has;
        r.can_withdraw = mine && r.state.waits();
        r.can_extend = mine && active;
        r.can_end = active
            && (mine
                || gives_any
                || (self.caller.user.is_some() && r.decided_by_key == self.caller.user)
                || (r.agent_id.is_some() && self.caller.has(Permission::AgentsStop)));
        Ok(())
    }

    /// Whether the caller sees the request: it is theirs, they answered it, they may give access in its project, it waits
    /// for them as a manager, or it gave an agent access and they may stop agents. An agent's request that its user has not sent is between those two.
    fn sees(&self, r: &AccessRequest) -> bool {
        let me = self.caller.user;
        (me.is_some() && (r.user_key == me || r.decided_by_key == me))
            || r.as_manager
            || (r.state != AccessRequestState::Draft && self.may_give(r))
            || (matches!(
                r.state,
                AccessRequestState::Active | AccessRequestState::Ended
            ) && r.agent_id.is_some()
                && self.caller.has(Permission::AgentsStop))
    }
}

/// The facts of the request's secrets that still exist where they were asked for.
async fn still_there(
    c: &mut PgConnection,
    r: &AccessRequest,
) -> Result<Vec<SecretFacts>, ApiError> {
    let Some((project, environment)) = r.place() else {
        return Ok(Vec::new());
    };
    let ids: Vec<Uuid> = r.items.iter().map(|s| s.id).collect();
    Ok(facts_of(c, project, environment, &ids)
        .await?
        .into_iter()
        .map(|(f, _)| f)
        .collect())
}

/// The named secrets of the environment, each with its name.
async fn facts_of(
    c: &mut PgConnection,
    project_id: Uuid,
    environment_id: Uuid,
    ids: &[Uuid],
) -> Result<Vec<(SecretFacts, String)>, ApiError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<(Uuid, String, bool, bool)> = sql::query_as(
        "SELECT s.id, s.name, s.restricted OR e.restricted, e.production FROM secrets s \
         JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
         WHERE s.id = ANY($1) AND s.project_id = $2 AND s.environment_id = $3 ORDER BY s.id",
    )
    .bind(ids)
    .bind(project_id)
    .bind(environment_id)
    .fetch_all(c)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(secret_id, name, restricted, production)| {
            let facts = SecretFacts {
                project_id,
                environment_id,
                secret_id,
                restricted,
                production,
            };
            (facts, name)
        })
        .collect())
}

/// One request, locked when `lock`, with what the caller may do. `404` for one they may not see.
async fn load(
    c: &mut PgConnection,
    me: &mut Me,
    id: Uuid,
    lock: bool,
) -> Result<AccessRequest, ApiError> {
    if lock {
        sql::query("SELECT 1 FROM access_requests WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *c)
            .await?;
    }
    let row = sql::query(concat!(cols!(), "WHERE r.id = $1"))
        .bind(id)
        .fetch_optional(&mut *c)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let mut r = from_row(&row)?;
    me.stand(c, &mut r).await?;
    if !me.sees(&r) {
        return Err(ApiError::not_found());
    }
    Ok(r)
}

/// Asks the manager of the user an open request is for before the others, when they may give it. Whoever reads the
/// `access_request.sent` event that follows tells them alone (`notify::fanout`).
async fn ask_first(
    c: &mut PgConnection,
    source: &Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    request: Uuid,
) -> Result<(), ApiError> {
    let row = sql::query(concat!(cols!(), "WHERE r.id = $1"))
        .bind(request)
        .fetch_one(&mut *c)
        .await?;
    let r = from_row(&row)?;
    let Some(user) = r.user_key else {
        return Ok(());
    };
    let Some(manager) = source.manager_of(c, org_id, user).await? else {
        return Ok(());
    };
    if manager == user {
        return Ok(());
    }
    let Some(mut me) = Me::user(c, source.clone(), org_id, manager).await? else {
        return Ok(());
    };
    if !me.reports.contains(&user) {
        me.reports.push(user);
    }
    if me.may_give(&r) || me.gives_as_manager(c, &r).await? {
        sql::query(
            "UPDATE access_requests SET asked_first = $2, ask_others_at = CASE WHEN EXISTS ( \
               SELECT 1 FROM access_request_approvers($1) a WHERE a.user_id <> $2) THEN now() + $3::interval END \
             WHERE id = $1",
        )
        .bind(request)
        .bind(manager)
        .bind(OTHERS_AFTER)
        .execute(&mut *c)
        .await?;
    }
    Ok(())
}

/// A request to make.
struct Ask {
    what: What,
    minutes: i32,
    reason: String,
    /// More time for this one, so having the access is no reason to refuse.
    extends: Option<Uuid>,
}

/// What is asked for.
enum What {
    /// Secrets of one environment; none for all of it.
    Secrets {
        project_id: Uuid,
        environment_id: Uuid,
        secrets: Vec<Uuid>,
        can_change: bool,
    },
    /// An MCP server's tools up to a risk.
    Server { named: Named, risk: RuleRisk },
}

/// Which MCP server.
enum Named {
    Id(Uuid),
    /// As an agent calls it, which may be no server of the workspace.
    Name(String),
}

/// What is asked for, checked: the columns that say it, and what decides who answers.
#[derive(Default)]
struct Checked {
    project_id: Option<Uuid>,
    environment_id: Option<Uuid>,
    can_change: bool,
    secrets: Vec<Uuid>,
    names: Vec<String>,
    server_id: Option<Uuid>,
    /// The server's name, or what the agent called it.
    server_name: Option<String>,
    /// Whether an agent asked by that name.
    by_name: bool,
    risk: Option<RuleRisk>,
    /// Whether the agent's user has it. The user's own answer is then all it takes.
    user_has: bool,
}

/// Who a request is for.
struct For<'a> {
    actor: Actor,
    /// The user, or the agent's user, with what they reach. `None`: an agent that has no user.
    user: Option<(Uuid, &'a mut Me)>,
    agent: Option<(Uuid, String)>,
}

/// Checks and keeps a request, and answers its id and whether it is new: asking again for what already waits is the same
/// request.
async fn open(
    c: &mut PgConnection,
    source: Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    mut who: For<'_>,
    ask: Ask,
) -> Result<(Uuid, bool), ApiError> {
    let reason = ask.reason.trim();
    if reason.is_empty()
        || reason.chars().count() > 500
        || reason.chars().any(|ch| ch.is_control() && ch != '\n')
    {
        return Err(ApiError::validation("`reason` is 1 to 500 characters"));
    }
    let user_id = who.user.as_ref().map(|(id, _)| *id);
    let agent_id = who.agent.as_ref().map(|(id, _)| *id);
    // One asker's requests are made one after the other, so the limits and "the same request" hold.
    sql::query("SELECT pg_advisory_xact_lock(hashtextextended('access_request:' || $1::text, 0))")
        .bind(agent_id.or(user_id))
        .execute(&mut *c)
        .await?;
    let extends = ask.extends;
    let it = match ask.what {
        What::Secrets { .. } => {
            check_secrets(
                c,
                source.clone(),
                org_id,
                &mut who,
                ask.what,
                ask.minutes,
                extends,
            )
            .await?
        }
        What::Server { named, risk } => {
            check_server(
                c,
                source.clone(),
                org_id,
                &who,
                (named, risk),
                ask.minutes,
                extends,
            )
            .await?
        }
    };

    // The same request, by the same user or agent. For a server an agent names, the same name: two names of one server
    // that were one request would tell the agent that it is there.
    macro_rules! same {
        ($more:literal) => {
            concat!(
                "SELECT r.id FROM access_requests r WHERE r.user_id IS NOT DISTINCT FROM $1 \
                   AND r.agent_id IS NOT DISTINCT FROM $2 AND r.environment_id IS NOT DISTINCT FROM $3 \
                   AND r.can_change = $4 \
                   AND $5::uuid[] = ARRAY(SELECT i.secret_id FROM access_request_items i \
                         WHERE i.org_id = r.org_id AND i.request_id = r.id ORDER BY i.secret_id) \
                   AND CASE WHEN $10 THEN lower(r.server_name) = lower($7) \
                            ELSE r.server_id IS NOT DISTINCT FROM $6 END \
                   AND r.risk_max IS NOT DISTINCT FROM $8 AND ",
                $more,
                " ORDER BY r.id DESC LIMIT 1"
            )
        };
    }
    let waiting =
        same!("r.state IN ('draft', 'open') AND r.closes_at > now() AND $9::text IS NOT NULL");
    let denied = same!("r.state = 'denied' AND r.decided_at > now() - $9::interval");
    for (text, waits) in [(waiting, true), (denied, false)] {
        let found: Option<Uuid> = sql::query_scalar(text)
            .bind(user_id)
            .bind(agent_id)
            .bind(it.environment_id)
            .bind(it.can_change)
            .bind(&it.secrets)
            .bind(it.server_id)
            .bind(&it.server_name)
            .bind(it.risk.map(RuleRisk::as_str))
            .bind(DENIED_FOR)
            .bind(it.by_name)
            .fetch_optional(&mut *c)
            .await?;
        match found {
            Some(id) if waits => return Ok((id, false)),
            Some(_) => {
                return Err(ApiError::conflict(
                    "This was denied less than an hour ago. Read the answer, and ask again later if something changed.",
                ));
            }
            None => {}
        }
    }
    let count: i64 = sql::query_scalar(
        "SELECT count(*) FROM access_requests WHERE state IN ('draft', 'open') AND closes_at > now() \
         AND CASE WHEN $2::uuid IS NULL THEN user_id = $1 AND agent_id IS NULL ELSE agent_id = $2 END",
    )
    .bind(user_id)
    .bind(agent_id)
    .fetch_one(&mut *c)
    .await?;
    let most = if agent_id.is_some() {
        MAX_OPEN_AGENT
    } else {
        MAX_OPEN_USER
    };
    if count >= most {
        return Err(ApiError::new(
            Problem::TooManyRequests,
            format!(
                "{most} requests wait for an answer already. One of them has to be answered or taken back first."
            ),
        ));
    }

    // An agent asks its own user first. More time that its user asks for goes on at once, unless they have the access
    // themselves and can say yes.
    let draft = agent_id.is_some() && user_id.is_some() && (extends.is_none() || it.user_has);
    let id: Uuid = sql::query_scalar(
        "INSERT INTO access_requests (org_id, project_id, environment_id, can_change, minutes, reason, user_id, \
           agent_id, agent_name, extends_id, state, closes_at, sent_at, server_id, server_name, risk_max) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now() + $12::interval, \
           CASE WHEN $11 = 'open' THEN now() END, $13, $14, $15) RETURNING id",
    )
    .bind(org_id)
    .bind(it.project_id)
    .bind(it.environment_id)
    .bind(it.can_change)
    .bind(ask.minutes)
    .bind(reason)
    .bind(user_id)
    .bind(agent_id)
    .bind(who.agent.as_ref().map(|(_, name)| name))
    .bind(extends)
    .bind(if draft { "draft" } else { "open" })
    .bind(waits(agent_id))
    .bind(it.server_id)
    .bind(&it.server_name)
    .bind(it.risk.map(RuleRisk::as_str))
    .fetch_one(&mut *c)
    .await?;
    sql::query(
        "INSERT INTO access_request_items (org_id, request_id, secret_id, secret_name) \
         SELECT $1, $2, s, n FROM unnest($3::uuid[], $4::text[]) AS t (s, n)",
    )
    .bind(org_id)
    .bind(id)
    .bind(&it.secrets)
    .bind(&it.names)
    .execute(&mut *c)
    .await?;
    let about = AccessRequestFacts {
        request_id: id,
        project_id: it.project_id,
        environment_id: it.environment_id,
        server_id: it.server_id,
        user: user_id,
        agent: agent_id,
    };
    if !draft {
        ask_first(c, &source, org_id, id).await?;
    }
    let event = audit::access_request_opened(who.actor, org_id, &about);
    audit::append(c, org_id, &event).await?;
    if !draft {
        let event = audit::access_request_sent(who.actor, org_id, &about);
        audit::append(c, org_id, &event).await?;
    }
    Ok((id, true))
}

fn has_already(agent: bool) -> ApiError {
    ApiError::conflict(if agent {
        "This agent has this access already."
    } else {
        "You have this access already."
    })
}

/// Checks an ask for secrets or an environment.
async fn check_secrets(
    c: &mut PgConnection,
    source: Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    who: &mut For<'_>,
    what: What,
    minutes: i32,
    extends: Option<Uuid>,
) -> Result<Checked, ApiError> {
    let What::Secrets {
        project_id,
        environment_id,
        secrets: mut ids,
        can_change,
    } = what
    else {
        return Err(ApiError::bare(Problem::Internal));
    };
    ids.sort_unstable();
    ids.dedup();
    if ids.len() > MAX_SECRETS {
        return Err(ApiError::validation(format!(
            "one request names at most {MAX_SECRETS} secrets: ask for the environment instead"
        )));
    }
    let agent_id = who.agent.as_ref().map(|(id, _)| *id);
    if agent_id.is_some() && can_change {
        return Err(ApiError::validation(
            "an agent uses secrets and never changes them",
        ));
    }
    let production: bool =
        sql::query_scalar("SELECT production FROM environments WHERE id = $1 AND project_id = $2")
            .bind(environment_id)
            .bind(project_id)
            .fetch_optional(&mut *c)
            .await?
            .ok_or_else(ApiError::not_found)?;
    let secrets = facts_of(c, project_id, environment_id, &ids).await?;
    if secrets.len() != ids.len() {
        return Err(ApiError::not_found());
    }
    let (facts, names): (Vec<SecretFacts>, Vec<String>) = secrets.into_iter().unzip();
    if let Some((_, me)) = &who.user {
        // Asking is no way to find out what exists: what they do not see is the same as what is not there.
        let sees = if facts.is_empty() {
            me.reach.scope.role_on(project_id).is_some()
                || me.reach.granted_in(project_id, environment_id).is_some()
        } else {
            facts.iter().all(|f| policy::may_see(&me.reach, f))
        };
        if !sees {
            return Err(ApiError::not_found());
        }
    }
    check_minutes(minutes, longest(production))?;
    let of_a_server: bool = sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM mcp_servers WHERE secret_id = ANY($1) AND NOT require_secret_grant)",
    )
    .bind(&ids)
    .fetch_one(&mut *c)
    .await?;
    if of_a_server {
        return Err(ApiError::conflict(
            "This secret is how an MCP server signs in. Ask for access to the server instead.",
        ));
    }

    let mut user_has = false;
    if let Some((_, me)) = &mut who.user {
        user_has = me
            .has(c, project_id, environment_id, &facts, can_change)
            .await?;
    }
    if extends.is_none() {
        let already = match agent_id {
            None => user_has,
            Some(agent) => {
                let place = (project_id, environment_id);
                agent_has(c, source, org_id, agent, &ids, user_has, place).await?
            }
        };
        if already {
            return Err(has_already(agent_id.is_some()));
        }
    }
    Ok(Checked {
        project_id: Some(project_id),
        environment_id: Some(environment_id),
        can_change,
        secrets: ids,
        names,
        user_has,
        ..Checked::default()
    })
}

/// Checks an ask for an MCP server. Every user sees the workspace's servers, so they hear at once when there is nothing
/// to ask for. An agent that does not reach the server hears nothing it could tell from no server at all.
async fn check_server(
    c: &mut PgConnection,
    source: Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    who: &For<'_>,
    (named, risk): (Named, RuleRisk),
    minutes: i32,
    extends: Option<Uuid>,
) -> Result<Checked, ApiError> {
    check_minutes(minutes, longest(needs_code(false, Some(risk))))?;
    let mut it = Checked {
        risk: Some(risk),
        ..Checked::default()
    };
    let id = match named {
        Named::Id(id) => Some(id),
        Named::Name(name) => {
            let fits = !name.trim().is_empty()
                && name.chars().count() <= 100
                && !name.chars().any(char::is_control);
            if !fits {
                return Err(ApiError::validation(
                    "`mcp_server` is the server's name, 1 to 100 characters",
                ));
            }
            let name = name.trim().to_owned();
            let id = mcp_servers::server_named(c, &name).await?;
            it.server_name = Some(name);
            it.by_name = true;
            id
        }
    };
    let Some(id) = id else {
        return Ok(it);
    };
    let server = mcp_servers::load_server(c, id, false).await?;
    let me = who.user.as_ref();
    it.user_has = me.is_some_and(|(_, me)| me.opens_for_own(id));
    let asked_for = match (&who.agent, me) {
        (Some((agent, _)), _) => AskedFor::Agent(*agent),
        (None, Some((user, _))) => AskedFor::User(*user),
        (None, None) => return Err(ApiError::bare(Problem::Internal)),
    };
    if who.agent.is_none() && it.user_has {
        return Err(ApiError::conflict(
            "You set the access to this server yourself: add a rule on its page.",
        ));
    }
    if extends.is_none() {
        let would = mcp_servers::would_open(c, &source, org_id, &server, asked_for, risk).await?;
        if who.agent.is_none() || would.reached {
            if would.opens == 0 {
                return Err(ApiError::conflict(
                    "This would open no more tools: they are open already, or a rule keeps them closed, or nobody has \
                     reviewed them yet.",
                ));
            }
            if !would.new {
                return Err(has_already(who.agent.is_some()));
            }
        }
    }
    it.server_id = Some(id);
    it.server_name.get_or_insert(server.display_name);
    Ok(it)
}

fn waits(agent: Option<Uuid>) -> &'static str {
    if agent.is_some() {
        AGENT_WAITS
    } else {
        USER_WAITS
    }
}

/// Whether the agent may use all of it now. A whole environment counts when the agent follows a user who has it, or
/// holds a grant on all of it.
async fn agent_has(
    c: &mut PgConnection,
    source: Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    agent: Uuid,
    secrets: &[Uuid],
    user_has: bool,
    (project_id, environment_id): (Uuid, Uuid),
) -> Result<bool, ApiError> {
    if !secrets.is_empty() {
        let reached = agent_reach::reached_among(c, source, org_id, agent, Some(secrets)).await?;
        return Ok(secrets.iter().all(|s| {
            reached
                .iter()
                .any(|g| g.secret_id == *s && g.mode == agent_reach::GrantMode::Relay)
        }));
    }
    let person = policy::agent_person(c, agent).await?;
    if user_has && person.is_some_and(|(_, follows)| follows) {
        return Ok(true);
    }
    // What the agent alone was given, then its own grant, which for a user's agent needs its user to have it too.
    Ok(sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM access_grants WHERE agent_id = $1 AND project_id = $2 AND secret_id IS NULL \
             AND (environment_id IS NULL OR environment_id = $3) AND expires_at > now()) \
           OR ($4 AND EXISTS (SELECT 1 FROM agent_grants WHERE agent_id = $1 AND project_id = $2 AND secret_id IS NULL \
             AND (environment_id IS NULL OR environment_id = $3) AND (expires_at IS NULL OR expires_at > now()) \
             AND (includes_restricted OR NOT EXISTS (SELECT 1 FROM secrets s \
               JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
               WHERE s.environment_id = $3 AND (s.restricted OR e.restricted)))))",
    )
    .bind(agent)
    .bind(project_id)
    .bind(environment_id)
    .bind(user_has || person.is_none())
    .fetch_one(&mut *c)
    .await?)
}

/// Ends the bound org's requests that nobody answered in time, so whoever asked hears it. Run by the fan-out and before
/// a request is answered; reads work it out from the time.
pub(crate) async fn expire_due(c: &mut PgConnection, org_id: Uuid) -> Result<(), sql::Error> {
    close(
        c,
        org_id,
        Actor::Service(ls_audit::service::CONTROL_PLANE),
        "expired",
        None,
    )
    .await
}

/// Takes back every waiting request that is for `user`, and passes on those that wait for them as a manager: they are
/// leaving the workspace.
pub(crate) async fn withdraw_all_of(
    c: &mut PgConnection,
    org_id: Uuid,
    user: Uuid,
    actor: Actor,
) -> Result<(), sql::Error> {
    close(c, org_id, actor, "withdrawn", Some(user)).await?;
    ask_others(c, org_id, Some(user)).await
}

/// Asks the others who may answer where the manager who was asked first has not answered in time. Run by the fan-out.
pub(crate) async fn ask_others_due(c: &mut PgConnection, org_id: Uuid) -> Result<(), sql::Error> {
    ask_others(c, org_id, None).await
}

/// Asks the others about the open requests that wait for `manager`, else about those whose time has come. The service
/// writes the event: that is how the fan-out knows that the manager was told before.
async fn ask_others(
    c: &mut PgConnection,
    org_id: Uuid,
    manager: Option<Uuid>,
) -> Result<(), sql::Error> {
    let rows = sql::query(
        "UPDATE access_requests SET ask_others_at = NULL \
         WHERE state = 'open' AND ask_others_at IS NOT NULL AND closes_at > now() \
           AND CASE WHEN $1::uuid IS NULL THEN ask_others_at <= now() ELSE asked_first = $1 END \
         RETURNING id, project_id, environment_id, server_id, user_id, agent_id",
    )
    .bind(manager)
    .fetch_all(&mut *c)
    .await?;
    for r in &rows {
        let actor = Actor::Service(ls_audit::service::CONTROL_PLANE);
        let event = audit::access_request_sent(actor, org_id, &facts_in(r)?);
        audit::append(&mut *c, org_id, &event).await?;
    }
    Ok(())
}

/// When the workspace's next request has to go to the others; `None` when none waits for a manager.
pub(crate) async fn others_due(
    c: &mut PgConnection,
    org_id: Uuid,
) -> Result<Option<OffsetDateTime>, sql::Error> {
    sql::query_scalar(
        "SELECT min(ask_others_at) FROM access_requests \
         WHERE org_id = $1 AND state = 'open' AND ask_others_at IS NOT NULL AND closes_at > now()",
    )
    .bind(org_id)
    .fetch_one(c)
    .await
}

fn facts_in(r: &sql::PgRow) -> Result<AccessRequestFacts, sql::Error> {
    Ok(AccessRequestFacts {
        request_id: r.try_get("id")?,
        project_id: r.try_get("project_id")?,
        environment_id: r.try_get("environment_id")?,
        server_id: r.try_get("server_id")?,
        user: r.try_get("user_id")?,
        agent: r.try_get("agent_id")?,
    })
}

/// Closes waiting requests: those of `user`, else those past their time.
async fn close(
    c: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    state: &'static str,
    user: Option<Uuid>,
) -> Result<(), sql::Error> {
    let rows = sql::query(
        "UPDATE access_requests SET state = $1, decided_at = now() \
         WHERE state IN ('draft', 'open') AND CASE WHEN $2::uuid IS NULL THEN closes_at <= now() ELSE user_id = $2 END \
         RETURNING id, project_id, environment_id, server_id, user_id, agent_id",
    )
    .bind(state)
    .bind(user)
    .fetch_all(&mut *c)
    .await?;
    for r in &rows {
        let event =
            audit::access_request_decided(actor, org_id, &facts_in(r)?, Code::new(state), None);
        audit::append(&mut *c, org_id, &event).await?;
    }
    Ok(())
}

/// What a user asks for: secrets (`project_id` and `environment_id`) or an MCP server (`server_id` and `risk_max`).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewAccessRequest {
    #[serde(default)]
    pub project_id: Option<Uuid>,
    #[serde(default)]
    pub environment_id: Option<Uuid>,
    /// An MCP server, for your agents.
    #[serde(default)]
    pub server_id: Option<Uuid>,
    /// With `server_id`: every reviewed tool up to this risk.
    #[serde(default)]
    pub risk_max: Option<RuleRisk>,
    /// Up to 10 secrets of the environment. Omit for all of it, new secrets included.
    #[serde(default)]
    #[schema(max_items = 10)]
    pub secret_ids: Vec<Uuid>,
    /// Also write new versions (default: use them, and let your agents use them).
    #[serde(default)]
    pub can_change: bool,
    /// How long, in minutes: 5 to 1440 in production and for `destructive`, to 43200 (30 days) elsewhere.
    #[schema(minimum = 5, maximum = 43200)]
    pub minutes: i32,
    /// Why, for whoever answers.
    #[schema(min_length = 1, max_length = 500)]
    pub reason: String,
}

#[utoipa::path(
    post,
    path = "/v1/access-requests",
    operation_id = "create_access_request",
    tag = "access requests",
    summary = "Ask for access to secrets, a whole environment or an MCP server, for a while",
    description = "For the caller, and so for the agents that follow them. The project's admins (for an MCP server its stewards) and the workspace's owners and admins may answer. Where the workspace knows who the caller's manager is and they may use it themselves (never production, a restricted secret or `destructive`), the manager may too and is asked first, the others after four hours; otherwise everyone who may answer is asked at once. A request for an MCP server that would open no more tools is refused (`409`). Asking again for what already waits answers the same request (`200`). `404` for a secret or environment the caller does not see, `409` when they have the access already or were denied it in the last hour, `429` with 20 requests waiting.",
    request_body = NewAccessRequest,
    responses(
        (status = 201, description = "Asked", body = AccessRequest, headers(("Location" = String, description = "URL of the new resource"))),
        (status = 200, description = "The same request waits already", body = AccessRequest),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn ask(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewAccessRequest>,
) -> Result<Response, ApiError> {
    let user = org.user.ok_or_else(ApiError::forbidden)?;
    let what = match (
        input.project_id.zip(input.environment_id),
        input.server_id.zip(input.risk_max),
    ) {
        (Some((project_id, environment_id)), None)
            if input.server_id.is_none() && input.risk_max.is_none() =>
        {
            What::Secrets {
                project_id,
                environment_id,
                secrets: input.secret_ids,
                can_change: input.can_change,
            }
        }
        (None, Some((id, risk)))
            if input.project_id.is_none()
                && input.environment_id.is_none()
                && input.secret_ids.is_empty()
                && !input.can_change =>
        {
            What::Server {
                named: Named::Id(id),
                risk,
            }
        }
        _ => {
            return Err(ApiError::validation(
                "give `project_id` and `environment_id`, or `server_id` and `risk_max`",
            ));
        }
    };
    let access = state.access(org);
    let source = state.project_access();
    let (request, new) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut me = Me::read(c, &access, source.clone()).await?;
                let who = For {
                    actor: org.actor(),
                    user: Some((user, &mut me)),
                    agent: None,
                };
                let ask = Ask {
                    what,
                    minutes: input.minutes,
                    reason: input.reason,
                    extends: None,
                };
                let (id, new) = open(c, source, org.org_id, who, ask).await?;
                Ok::<_, ApiError>((load(c, &mut me, id, false).await?, new))
            })
        })
        .await?;
    Ok(answer(request, new))
}

fn answer(request: AccessRequest, new: bool) -> Response {
    if new {
        tracing::info!(request_id = %request.id, "access request opened");
        created(format!("/v1/access-requests/{}", request.id), request)
    } else {
        (StatusCode::OK, Json(request)).into_response()
    }
}

/// What an agent asks for: secrets of one environment, or all of it, where an id is enough by itself and a name needs
/// `project` and `environment`; or an MCP server by its name, with `risk_max`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentAccessRequest {
    pub agent_id: Uuid,
    /// Secrets of one environment, by id (`sec_...`). At most 10, with those of `secret_names`.
    #[serde(default)]
    pub secret_ids: Vec<String>,
    /// Secrets by their names in `project` and `environment`.
    #[serde(default)]
    pub secret_names: Vec<String>,
    /// Every secret of this environment (`env_...`), when no secret is given.
    #[serde(default)]
    pub environment_id: Option<String>,
    /// The project's name.
    #[serde(default)]
    pub project: Option<String>,
    /// The environment's name.
    #[serde(default)]
    pub environment: Option<String>,
    /// An MCP server, by its name or its slug. The answer is the same when the workspace has none like it.
    #[serde(default)]
    pub mcp_server: Option<String>,
    /// With `mcp_server`: every reviewed tool up to this risk.
    #[serde(default)]
    pub risk_max: Option<RuleRisk>,
    pub minutes: i32,
    pub reason: String,
}

/// The project and environment with these names. An agent that acts for no user names only projects where it was given
/// something: nobody's view says what else it may know of.
async fn place_named(
    c: &mut PgConnection,
    agent: Uuid,
    of_a_user: bool,
    project: &str,
    environment: &str,
) -> Result<Option<(Uuid, Uuid)>, sql::Error> {
    sql::query_as(
        "SELECT p.id, e.id FROM projects p JOIN environments e ON e.org_id = p.org_id AND e.project_id = p.id \
         WHERE p.name = $1 AND e.name = $2 \
           AND ($3 OR EXISTS (SELECT 1 FROM agent_grants g WHERE g.agent_id = $4 AND g.project_id = p.id \
                              AND (g.expires_at IS NULL OR g.expires_at > now())))",
    )
    .bind(project)
    .bind(environment)
    .bind(of_a_user)
    .bind(agent)
    .fetch_optional(c)
    .await
}

/// The secrets, or the environment, that an agent names. `404` when any of it is not there.
async fn secrets_named(
    c: &mut PgConnection,
    input: &AgentAccessRequest,
    named: Option<(String, String)>,
    of_a_user: bool,
) -> Result<What, ApiError> {
    let mut secrets = Vec::with_capacity(input.secret_ids.len());
    for s in &input.secret_ids {
        secrets.push(PublicKind::Secret.resolve(c, s).await?);
    }
    let environment = PublicKind::Environment
        .resolve_opt(c, input.environment_id.as_deref())
        .await?;
    let place: Option<(Uuid, Uuid)> = if let Some((project, environment)) = named {
        let place = place_named(c, input.agent_id, of_a_user, &project, &environment);
        place.await?
    } else if let Some(first) = secrets.first() {
        sql::query_as("SELECT project_id, environment_id FROM secrets WHERE id = $1")
            .bind(first)
            .fetch_optional(&mut *c)
            .await?
    } else {
        sql::query_as("SELECT project_id, id FROM environments WHERE id = $1")
            .bind(environment)
            .fetch_optional(&mut *c)
            .await?
    };
    let (project_id, environment_id) = place.ok_or_else(ApiError::not_found)?;
    if !input.secret_names.is_empty() {
        let found: Vec<Uuid> = sql::query_scalar(
            "SELECT id FROM secrets WHERE environment_id = $1 AND name = ANY($2)",
        )
        .bind(environment_id)
        .bind(&input.secret_names)
        .fetch_all(&mut *c)
        .await?;
        let mut names = input.secret_names.clone();
        names.sort_unstable();
        names.dedup();
        if found.len() != names.len() {
            return Err(ApiError::not_found());
        }
        secrets.extend(found);
    }
    Ok(What::Secrets {
        project_id,
        environment_id,
        secrets,
        can_change: false,
    })
}

/// How the request `acr_...` of `agent` stands, as the state that a held call has (`agent_approvals`): the gateway asks
/// about both in one way. With it the MCP server it is for, by its slug. `None` when the agent made no such request.
pub(super) async fn stands(
    c: &mut PgConnection,
    agent: Uuid,
    request: &str,
) -> Result<Option<(AccessRequestState, Option<String>)>, sql::Error> {
    let row = sql::query(
        "SELECT r.state, r.closes_at, r.ends_at, r.ended_at, s.slug FROM access_requests r \
         LEFT JOIN mcp_servers s ON s.org_id = r.org_id AND s.id = r.server_id \
         WHERE r.public_id = $1 AND r.agent_id = $2",
    )
    .bind(request)
    .bind(agent)
    .fetch_optional(c)
    .await?;
    row.map(|r| Ok((AccessRequestState::read(&r)?, r.try_get("slug")?)))
        .transpose()
}

/// What the agent may be told: nothing here names a user.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentAccessRequested {
    /// `acr_...`
    pub request_id: String,
    /// Whether the agent's own user has it (`draft`), or whoever may give the access (`open`).
    pub state: AccessRequestState,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub closes_at: OffsetDateTime,
}

#[utoipa::path(
    post,
    path = "/internal/v1/gateway/access-requests",
    operation_id = "agent_access_request",
    tag = "internal",
    summary = "An agent asks for access (gateway only)",
    description = "Goes to the agent's own user first; an agent with no user asks whoever may give the access. Asking again for what already waits answers the same request. `404` for what the agent's user does not see, the same as for what does not exist. For an MCP server the answer is always the same, whether or not the workspace has it.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
    ),
    request_body = AgentAccessRequest,
    responses(
        (status = 200, description = "OK", body = AgentAccessRequested),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn agent_asks(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<AgentAccessRequest>,
) -> Result<Json<AgentAccessRequested>, ApiError> {
    let server = input.mcp_server.clone().zip(input.risk_max);
    let for_secrets = input.project.is_some()
        || input.environment.is_some()
        || input.environment_id.is_some()
        || !input.secret_ids.is_empty()
        || !input.secret_names.is_empty();
    if (server.is_some() && for_secrets)
        || (server.is_none() && (input.mcp_server.is_some() || input.risk_max.is_some()))
    {
        return Err(ApiError::validation(
            "give `mcp_server` with `risk_max` alone, or secrets",
        ));
    }
    let named = input.project.clone().zip(input.environment.clone());
    if server.is_none()
        && named.is_none()
        && (!input.secret_names.is_empty()
            || (input.secret_ids.is_empty() && input.environment_id.is_none()))
    {
        return Err(ApiError::validation(
            "give the ids of secrets, or the names of a project and its environment",
        ));
    }
    if input.secret_ids.len() + input.secret_names.len() > MAX_SECRETS {
        return Err(ApiError::validation(format!(
            "one request names at most {MAX_SECRETS} secrets: ask for the environment instead"
        )));
    }
    let source = state.project_access();
    let (org_id, agent_id) = (org.org_id, input.agent_id);
    let asked = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let agent: Option<(String, Option<Uuid>)> = sql::query_as(concat!(
                    "SELECT a.name, a.owner_user_id FROM agents a WHERE a.id = $1 AND NOT coalesce(",
                    agent_reach::agent_refused!(),
                    ", false)"
                ))
                .bind(input.agent_id)
                .fetch_optional(&mut *c)
                .await?;
                let (name, owner) = agent.ok_or_else(ApiError::not_found)?;
                let what = match server {
                    Some((name, risk)) => What::Server {
                        named: Named::Name(name),
                        risk,
                    },
                    None => secrets_named(c, &input, named, owner.is_some()).await?,
                };
                let mut me = match owner {
                    Some(user) => Me::user(c, source.clone(), org_id, user).await?,
                    None => None,
                };
                let who = For {
                    actor: Actor::Agent(input.agent_id),
                    user: owner.zip(me.as_mut()),
                    agent: Some((input.agent_id, name)),
                };
                let ask = Ask {
                    what,
                    minutes: input.minutes,
                    reason: input.reason,
                    extends: None,
                };
                let (id, _) = open(c, source, org_id, who, ask).await?;
                let row = sql::query(
                    "SELECT public_id, state, closes_at, ends_at, ended_at FROM access_requests WHERE id = $1",
                )
                .bind(id)
                .fetch_one(&mut *c)
                .await?;
                Ok::<_, ApiError>(AgentAccessRequested {
                    request_id: row.try_get("public_id")?,
                    state: AccessRequestState::read(&row)?,
                    closes_at: utc(&row, "closes_at")?,
                })
            })
        })
        .await
        .map_err(|e: ApiError| match e.kind {
            // In words: the gateway tells this answer from that of an API that has no such path.
            Problem::NotFound => ApiError::new(
                Problem::NotFound,
                "Nothing like that is there for this agent to ask for.",
            ),
            _ => e,
        })?;
    tracing::info!(agent_id = %agent_id, "access request opened by an agent");
    Ok(Json(asked))
}

/// Which requests to list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessRequestView {
    /// The caller's own, and those of their agents.
    Me,
    /// Those that wait for the caller's answer.
    Approval,
}

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct AccessRequestListParams {
    /// `me`: the caller's own and their agents'. `approval`: those that wait for the caller's answer. Omit for every one
    /// they may see.
    #[param(inline)]
    pub r#for: Option<AccessRequestView>,
    /// `true`: only those that wait for an answer. `false`: only those that do not any more.
    pub waiting: Option<bool>,
    /// Page size, 1 to 100 (default 50).
    pub limit: Option<u32>,
    /// Opaque cursor: the `next` value of the previous page.
    pub cursor: Option<String>,
}

/// As [`Me::may_give`]: `$2` the projects where they may give access (null: all of them), `$7` whether they answer for
/// every MCP server, `$8` the servers they are a steward of, `$9` what waits for them as a manager.
macro_rules! may_give {
    () => {
        "(CASE WHEN r.server_name IS NULL THEN $2::uuid[] IS NULL OR r.project_id = ANY($2) \
              ELSE $7 OR coalesce(r.server_id = ANY($8), false) END OR r.id = ANY($9))"
    };
}

#[utoipa::path(
    get,
    path = "/v1/access-requests",
    operation_id = "list_access_requests",
    tag = "access requests",
    summary = "List requests for access",
    description = "Newest first: the caller's own, their agents', those they answered, and, for a project's admins, an MCP server's stewards, the workspace's owners and admins and a user's manager, those they may answer. An agent's request that its user has not sent on is shown to that user alone.",
    params(AccessRequestListParams),
    responses(
        (status = 200, description = "A page of requests", body = Paged<AccessRequest>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(params): ApiQuery<AccessRequestListParams>,
) -> Result<Json<Paged<AccessRequest>>, ApiError> {
    let page: Page = PageParams::of(params.limit, params.cursor).resolve()?;
    let access = state.access(org);
    let source = state.project_access();
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut me = Me::read(c, &access, source.clone()).await?;
                // The projects where they may give access; `None` for all of them.
                let managed: Option<Vec<Uuid>> = (!me.caller.has(Permission::ProjectsAll)).then(|| {
                    let mine = me.reach.scope.projects.keys().copied();
                    mine.filter(|p| me.manages(*p)).collect()
                });
                let from_reports = me.waits_as_manager(c).await?;
                let rows = sql::query(concat!(
                    cols!(),
                    "WHERE ($3::uuid IS NULL OR r.id < $3) \
                       AND CASE $5 \
                         WHEN 'me' THEN r.user_id = $1 \
                         WHEN 'approval' THEN r.closes_at > now() AND ((r.state = 'draft' AND r.user_id = $1) \
                           OR (r.state = 'open' AND r.user_id IS DISTINCT FROM $1 AND ",
                    may_give!(),
                    ")) ELSE r.user_id = $1 OR r.decided_by = $1 \
                           OR (NOT (r.state = 'draft' AND r.closes_at > now()) AND ",
                    may_give!(),
                    ") END \
                       AND ($6::boolean IS NULL OR $6 = (r.state IN ('draft', 'open') AND r.closes_at > now())) \
                     ORDER BY r.id DESC LIMIT $4"
                ))
                .bind(org.user)
                .bind(managed)
                .bind(page.after)
                .bind(page.fetch())
                .bind(params.r#for.map(|v| match v {
                    AccessRequestView::Me => "me",
                    AccessRequestView::Approval => "approval",
                }))
                .bind(params.waiting)
                .bind(me.runs_servers())
                .bind(&me.stewards)
                .bind(from_reports)
                .fetch_all(&mut *c)
                .await?;
                let mut out = Vec::with_capacity(rows.len());
                for row in &rows {
                    let mut r = from_row(row)?;
                    me.stand(c, &mut r).await?;
                    out.push(r);
                }
                Ok::<_, ApiError>(out)
            })
        })
        .await?;
    Ok(Json(Paged::new(rows, page, |r| r.id)))
}

#[utoipa::path(
    get,
    path = "/v1/access-requests/{request_id}",
    operation_id = "get_access_request",
    tag = "access requests",
    summary = "One request for access",
    params(("request_id" = Uuid, Path, description = "Request id")),
    responses(
        (status = 200, description = "OK", body = AccessRequest),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_one(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(request_id): ApiPath<Uuid>,
) -> Result<Json<AccessRequest>, ApiError> {
    let access = state.access(org);
    let source = state.project_access();
    let request = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut me = Me::read(c, &access, source.clone()).await?;
                load(c, &mut me, request_id, false).await
            })
        })
        .await?;
    Ok(Json(request))
}

fn answered() -> ApiError {
    ApiError::conflict("This request was already answered, taken back or closed.")
}

#[utoipa::path(
    post,
    path = "/v1/access-requests/{request_id}/send",
    operation_id = "send_access_request",
    tag = "access requests",
    summary = "Send your agent's request to whoever may give the access",
    description = "For the user whose agent asked, when they do not have the access themselves. The access, if approved, is that agent's alone. `409` when they have it (they approve it themselves), and when a yes would give nothing.",
    params(("request_id" = Uuid, Path, description = "Request id")),
    responses(
        (status = 200, description = "Sent", body = AccessRequest),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn send(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(request_id): ApiPath<Uuid>,
) -> Result<Json<AccessRequest>, ApiError> {
    let access = state.access(org);
    let source = state.project_access();
    let request = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut me = Me::read(c, &access, source.clone()).await?;
                let r = load(c, &mut me, request_id, true).await?;
                if r.state != AccessRequestState::Draft {
                    return Err(answered());
                }
                if !r.can_send {
                    return Err(nothing_to_give(&r).unwrap_or_else(|| {
                        ApiError::conflict(
                            "You have this access yourself, so you can approve it for your agent.",
                        )
                    }));
                }
                sql::query(
                    "UPDATE access_requests SET state = 'open', sent_at = now(), closes_at = now() + $2::interval \
                     WHERE id = $1",
                )
                .bind(request_id)
                .bind(waits(r.agent_id))
                .execute(&mut *c)
                .await?;
                ask_first(c, &source, org.org_id, request_id).await?;
                let event = audit::access_request_sent(org.actor(), org.org_id, &r.facts());
                audit::append(c, org.org_id, &event).await?;
                load(c, &mut me, request_id, false).await
            })
        })
        .await?;
    Ok(Json(request))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessDecision {
    Approve,
    Deny,
}

/// The answer to a request.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AccessAnswer {
    pub decision: AccessDecision,
    /// How long, in minutes, when that is less than was asked for. For `approve` only.
    #[serde(default)]
    #[schema(minimum = 5, maximum = 43200)]
    pub minutes: Option<i32>,
    /// What whoever asked reads with the answer.
    #[serde(default)]
    #[schema(max_length = 500)]
    pub note: Option<String>,
}

#[utoipa::path(
    post,
    path = "/v1/access-requests/{request_id}/decision",
    operation_id = "decide_access_request",
    tag = "access requests",
    summary = "Approve or deny a request for access",
    description = "By a project's admin (for an MCP server one of its stewards), a workspace owner or admin, or the manager of the user it is for where they may use it themselves outside production, and never by the user it is for; an agent's own user approves it when they have the access themselves. The access starts at once, is for exactly what was asked, and ends after `minutes`, or the time asked for. Approving access to production, or to an MCP server's `destructive` tools, takes a code entered in the last 10 minutes from a user with two-factor authentication on (`403` step-up-required). `409` when it was answered already.",
    params(("request_id" = Uuid, Path, description = "Request id")),
    request_body = AccessAnswer,
    responses(
        (status = 200, description = "The request, answered", body = AccessRequest),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn decide(
    State(state): State<AppState>,
    org: OrgBinding,
    session: Option<HumanSession>,
    ApiPath(request_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<AccessAnswer>,
) -> Result<Json<AccessRequest>, ApiError> {
    let note = note_of(input.note)?;
    let approve = input.decision == AccessDecision::Approve;
    if !approve && input.minutes.is_some() {
        return Err(ApiError::validation("`minutes` is for `approve` only"));
    }
    // Read before the transaction, and answered only where it is asked for.
    let code = match &session {
        Some(s) if approve => fresh_code(&state, s).await,
        Some(_) => Ok(()),
        None if org.dev => Ok(()),
        None => Err(ApiError::forbidden()),
    };
    let access = state.access(org);
    let source = state.project_access();
    let request = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut me = Me::read(c, &access, source.clone()).await?;
                me.check_report(c, request_id).await?;
                let r = load(c, &mut me, request_id, true).await?;
                if !r.state.waits() {
                    return Err(answered());
                }
                if approve {
                    if !r.can_approve {
                        return Err(may_not_approve(&me, &r));
                    }
                    let minutes = input.minutes.unwrap_or(r.longest_minutes);
                    check_minutes(minutes, r.longest_minutes)?;
                    if r.needs_code {
                        code?;
                    }
                    give(c, &org, &me, &r, minutes, &note).await?;
                } else {
                    if !r.can_deny {
                        return Err(ApiError::forbidden());
                    }
                    sql::query(
                        "UPDATE access_requests SET state = 'denied', decided_by = $2, decided_at = now(), \
                           decision_note = $3 WHERE id = $1",
                    )
                    .bind(request_id)
                    .bind(org.user)
                    .bind(&note)
                    .execute(&mut *c)
                    .await?;
                    let event = audit::access_request_decided(
                        org.actor(),
                        org.org_id,
                        &r.facts(),
                        Code::new("denied"),
                        None,
                    );
                    audit::append(c, org.org_id, &event).await?;
                }
                load(c, &mut me, request_id, false).await
            })
        })
        .await?;
    tracing::info!(request_id = %request_id, approved = approve, "access request decided");
    Ok(Json(request))
}

/// Why nobody can say yes to it now, when that is so: there is no such MCP server, or nothing to open on it.
fn nothing_to_give(r: &AccessRequest) -> Option<ApiError> {
    let server = r.server.as_ref()?;
    if server.id.is_none() {
        return Some(ApiError::conflict(
            "This workspace has no MCP server with that name, so there is nothing to give access to.",
        ));
    }
    (server.opens == Some(0)).then(|| {
        ApiError::conflict(
            "A yes would open no more tools: they are open already, or a rule keeps them closed, or nobody has \
             reviewed them yet.",
        )
    })
}

fn may_not_approve(me: &Me, r: &AccessRequest) -> ApiError {
    if let Some(why) = nothing_to_give(r) {
        return why;
    }
    if r.can_deny && r.server.is_some() && me.caller.user != r.user_key {
        return mcp_servers::not_for_yourself();
    }
    if me.caller.user.is_none() || me.caller.user != r.user_key {
        return ApiError::forbidden();
    }
    ApiError::new(
        Problem::Forbidden,
        if r.agent_id.is_some() {
            "You do not have this access yourself, so you cannot approve it for your agent. Send the request on."
        } else {
            "Nobody approves their own request."
        },
    )
}

/// Approves the request (locked, and checked to be the caller's to approve) and writes the grants it is for.
async fn give(
    c: &mut PgConnection,
    org: &OrgBinding,
    me: &Me,
    r: &AccessRequest,
    minutes: i32,
    note: &str,
) -> Result<(), ApiError> {
    let gone = |what: &str| {
        ApiError::conflict(format!(
            "{what}, so there is nothing to give access to. Deny the request."
        ))
    };
    if still_there(c, r).await?.len() != r.items.len() {
        return Err(gone("One of these secrets was deleted or moved"));
    }
    if let Some(agent) = r.agent_id {
        let owner: Option<Option<Uuid>> =
            sql::query_scalar("SELECT owner_user_id FROM agents WHERE id = $1 FOR SHARE")
                .bind(agent)
                .fetch_optional(&mut *c)
                .await?;
        if owner != Some(r.user_key) {
            return Err(gone("This agent was deleted"));
        }
    }
    let own_agent = r.agent_id.is_some() && org.user.is_some() && org.user == r.user_key;
    let basis = if own_agent {
        Code::new("own_agent")
    } else if me.caller.has(if r.server.is_some() {
        Permission::McpServers
    } else {
        Permission::ProjectsAll
    }) {
        Code::new("owner")
    } else if r.as_manager {
        Code::new("manager")
    } else if r.server.is_some() {
        Code::new("steward")
    } else {
        Code::new("project_admin")
    };
    let ends: OffsetDateTime = sql::query_scalar(
        "UPDATE access_requests SET state = 'approved', decided_by = $2, decided_at = now(), basis = $3, \
           decision_note = $4, ends_at = now() + make_interval(mins => $5) WHERE id = $1 RETURNING ends_at",
    )
    .bind(r.id)
    .bind(org.user)
    .bind(basis.as_str())
    .bind(note)
    .bind(minutes)
    .fetch_one(&mut *c)
    .await?;
    let actor = org.actor();
    let event = audit::access_request_decided(
        actor,
        org.org_id,
        &r.facts(),
        Code::new("approved"),
        Some((basis, ends)),
    );
    audit::append(c, org.org_id, &event).await?;

    if let Some(server) = &r.server {
        let (Some(id), Some(who)) = (server.id, r.asked_for()) else {
            return Err(ApiError::bare(Problem::Internal));
        };
        let by = (r.id, ends);
        return mcp_servers::give_requested(c, org, id, who, server.risk_max, by).await;
    }
    let (project_id, environment_id) =
        r.place().ok_or_else(|| ApiError::bare(Problem::Internal))?;
    let targets: Vec<Option<Uuid>> = if r.items.is_empty() {
        vec![None]
    } else {
        r.items.iter().map(|s| Some(s.id)).collect()
    };
    for secret_id in targets {
        let event = match (r.user_key, r.agent_id) {
            // The user's own, or that of one agent of theirs, beyond what they may use themselves.
            (Some(user), agent) if !own_agent => {
                let grant_id: Uuid = sql::query_scalar(
                    "INSERT INTO access_grants (org_id, project_id, environment_id, secret_id, user_id, agent_id, \
                       request_id, can_write, expires_at, created_by) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id",
                )
                .bind(org.org_id)
                .bind(project_id)
                .bind(environment_id)
                .bind(secret_id)
                .bind(user)
                .bind(agent)
                .bind(r.id)
                .bind(r.can_change)
                .bind(ends)
                .bind(org.user)
                .fetch_one(&mut *c)
                .await?;
                let facts = AccessGrantFacts {
                    grant_id,
                    project_id,
                    environment_id: Some(environment_id),
                    secret_id,
                    user: Some(user),
                    group: None,
                    can_write: r.can_change,
                    expires_at: Some(ends),
                };
                audit::for_one_agent(audit::access_grant_given(actor, &facts), agent)
            }
            // An agent's own grant: for a user's agent it works only while its user has the access.
            (_, Some(agent)) => {
                let grant_id: Uuid = sql::query_scalar(
                    "INSERT INTO agent_grants (public_id, org_id, agent_id, project_id, environment_id, secret_id, mode, \
                       includes_restricted, request_id, expires_at, created_by) \
                     VALUES (new_public_id(CASE WHEN $5::uuid IS NULL THEN 'sgr' ELSE 'grt' END), $1, $2, $3, $4, $5, \
                       'relay', $5::uuid IS NULL, $6, $7, $8) RETURNING id",
                )
                .bind(org.org_id)
                .bind(agent)
                .bind(project_id)
                .bind(environment_id)
                .bind(secret_id)
                .bind(r.id)
                .bind(ends)
                .bind(org.user)
                .fetch_one(&mut *c)
                .await?;
                match secret_id {
                    Some(s) => audit::grant_created(
                        actor,
                        grant_id,
                        agent,
                        s,
                        agent_reach::GrantMode::Relay.audit_code(),
                        Some(ends),
                    ),
                    None => audit::scope_grant_created(
                        actor,
                        grant_id,
                        agent,
                        project_id,
                        Some(environment_id),
                        Some(ends),
                    ),
                }
            }
            // The table keeps a request from being for neither.
            _ => return Err(ApiError::bare(Problem::Internal)),
        };
        audit::append(c, org.org_id, &audit::by_request(event, r.id)).await?;
    }
    Ok(())
}

#[utoipa::path(
    post,
    path = "/v1/access-requests/{request_id}/withdraw",
    operation_id = "withdraw_access_request",
    tag = "access requests",
    summary = "Take back a request that waits",
    description = "For the user it is for, or whose agent asked. `409` when it was answered already.",
    params(("request_id" = Uuid, Path, description = "Request id")),
    responses(
        (status = 200, description = "Taken back", body = AccessRequest),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn withdraw(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(request_id): ApiPath<Uuid>,
) -> Result<Json<AccessRequest>, ApiError> {
    let access = state.access(org);
    let source = state.project_access();
    let request = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut me = Me::read(c, &access, source.clone()).await?;
                let r = load(c, &mut me, request_id, true).await?;
                if !r.state.waits() {
                    return Err(answered());
                }
                if !r.can_withdraw {
                    return Err(ApiError::forbidden());
                }
                sql::query(
                    "UPDATE access_requests SET state = 'withdrawn', decided_at = now() WHERE id = $1",
                )
                .bind(request_id)
                .execute(&mut *c)
                .await?;
                let event = audit::access_request_decided(
                    org.actor(),
                    org.org_id,
                    &r.facts(),
                    Code::new("withdrawn"),
                    None,
                );
                audit::append(c, org.org_id, &event).await?;
                load(c, &mut me, request_id, false).await
            })
        })
        .await?;
    Ok(Json(request))
}

/// More time.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MoreTime {
    /// How long from the yes, in minutes.
    #[schema(minimum = 5, maximum = 43200)]
    pub minutes: i32,
    #[schema(min_length = 1, max_length = 500)]
    pub reason: String,
}

#[utoipa::path(
    post,
    path = "/v1/access-requests/{request_id}/extend",
    operation_id = "extend_access_request",
    tag = "access requests",
    summary = "Ask for more time",
    description = "A new request for the same access, which names this one (`extends_id`) and is answered like any other. The access there is ends on time when nobody answers. `409` when it is over: ask anew.",
    params(("request_id" = Uuid, Path, description = "Request id")),
    request_body = MoreTime,
    responses(
        (status = 201, description = "Asked", body = AccessRequest, headers(("Location" = String, description = "URL of the new resource"))),
        (status = 200, description = "The same request waits already", body = AccessRequest),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn extend(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(request_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<MoreTime>,
) -> Result<Response, ApiError> {
    let access = state.access(org);
    let source = state.project_access();
    let (request, new) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut me = Me::read(c, &access, source.clone()).await?;
                let r = load(c, &mut me, request_id, true).await?;
                if r.state != AccessRequestState::Active {
                    return Err(ApiError::conflict("This access is over. Ask for it again."));
                }
                let user = r
                    .user_key
                    .filter(|_| r.can_extend)
                    .ok_or_else(ApiError::forbidden)?;
                let who = For {
                    actor: org.actor(),
                    user: Some((user, &mut me)),
                    agent: r.agent_id.zip(r.agent_name.clone()),
                };
                let what = match (&r.server, r.place()) {
                    (Some(server), _) => What::Server {
                        named: Named::Id(server.id.ok_or_else(ApiError::not_found)?),
                        risk: server.risk_max,
                    },
                    (None, Some((project_id, environment_id))) => What::Secrets {
                        project_id,
                        environment_id,
                        secrets: r.items.iter().map(|s| s.id).collect(),
                        can_change: r.can_change,
                    },
                    (None, None) => return Err(ApiError::bare(Problem::Internal)),
                };
                let ask = Ask {
                    what,
                    minutes: input.minutes,
                    reason: input.reason,
                    extends: Some(r.id),
                };
                let (id, new) = open(c, source, org.org_id, who, ask).await?;
                Ok::<_, ApiError>((load(c, &mut me, id, false).await?, new))
            })
        })
        .await?;
    Ok(answer(request, new))
}

#[utoipa::path(
    post,
    path = "/v1/access-requests/{request_id}/end",
    operation_id = "end_access_request",
    tag = "access requests",
    summary = "End the access a request gave, before its time",
    description = "By the user who has it or whose agent has it, whoever approved it, and those who may answer a request like it; an agent's also by whoever may stop agents. The gateway follows within 10 seconds. `409` when it is over already.",
    params(("request_id" = Uuid, Path, description = "Request id")),
    responses(
        (status = 200, description = "Ended", body = AccessRequest),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn end(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(request_id): ApiPath<Uuid>,
) -> Result<Json<AccessRequest>, ApiError> {
    let access = state.access(org);
    let source = state.project_access();
    let request = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut me = Me::read(c, &access, source.clone()).await?;
                let r = load(c, &mut me, request_id, true).await?;
                if r.state != AccessRequestState::Active {
                    return Err(ApiError::conflict("This access is over already."));
                }
                if !r.can_end {
                    return Err(ApiError::forbidden());
                }
                sql::query(
                    "UPDATE access_requests SET ended_at = now(), ended_by = $2 WHERE id = $1",
                )
                .bind(request_id)
                .bind(org.user)
                .execute(&mut *c)
                .await?;
                sql::query("DELETE FROM access_grants WHERE request_id = $1")
                    .bind(request_id)
                    .execute(&mut *c)
                    .await?;
                sql::query("DELETE FROM agent_grants WHERE request_id = $1")
                    .bind(request_id)
                    .execute(&mut *c)
                    .await?;
                sql::query("DELETE FROM mcp_access_rules WHERE request_id = $1")
                    .bind(request_id)
                    .execute(&mut *c)
                    .await?;
                let event = audit::access_request_ended(org.actor(), org.org_id, &r.facts());
                audit::append(c, org.org_id, &event).await?;
                load(c, &mut me, request_id, false).await
            })
        })
        .await?;
    tracing::info!(request_id = %request_id, "access ended early");
    Ok(Json(request))
}
