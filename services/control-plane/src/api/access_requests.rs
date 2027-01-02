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

/// As [`Me::may_give`]: `$2` the projects where they may give access (null: all of them), `$7` whether they answer for
/// every MCP server, `$8` the servers they are a steward of, `$9` what waits for them as a manager.
macro_rules! may_give {
    () => {
        "(CASE WHEN r.server_name IS NULL THEN $2::uuid[] IS NULL OR r.project_id = ANY($2) \
              ELSE $7 OR coalesce(r.server_id = ANY($8), false) END OR r.id = ANY($9))"
    };
}

mod answering;
mod asking;
mod me;
mod notices;
mod open;

pub use answering::*;
pub use asking::*;
use me::*;
pub(crate) use notices::*;
use open::*;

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
pub(super) async fn load(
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
