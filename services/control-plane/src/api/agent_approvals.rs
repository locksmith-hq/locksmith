//! A person says yes to one action of an agent (agent data model v2, slice V6).
//!
//! A limits rule (V5) whose effect is `approve` holds a matching relay call. An agent's client gives up long before a
//! person answers, so the gateway refuses the call at once and asks here what to do
//! (`POST /internal/v1/gateway/relay-approvals`):
//!
//! * `pass`: a person approved this exact call (once: the pass is used up here), or calls to its method, host and path
//!   that the same rule holds (for a while; never a `DELETE`). The gateway lets the call through.
//! * `waiting`: an approval is open for a person to decide. The first held call opens it, and the same call again
//!   while it is open names it.
//! * `denied`: a person denied this call in the last hour.
//! * `busy`: the agent has too many approvals open already.
//!
//! The people who may decide are the people who may change the agent's limits: workspace owners and admins, and the
//! agent's own people (whoever can take a limit off can let one call through). Where an owner or admin set a limit
//! that asks first, the agent's own people may only refuse ([`Standing::may_approve`]): nobody approves past a control that
//! somebody else put on them. Approving a `DELETE` in production takes a fresh two-factor code from a user who has
//! two-factor authentication on ([`fresh_code`]). A user's agent asks its person, and owners and admins too when the
//! limit is theirs; an agent identity's ask goes to owners and admins. Where users or groups were chosen for an
//! environment's calls (a private build, migration 0191), they approve instead of the agent's own people, who may still
//! refuse ([`Standing`]). The agent may ask how its own approval stands
//! ([`relay_approval_status`]). The call itself is known by its hash; the person deciding sees its
//! method, host and path and what its query, headers and body say, with anything named or shaped like a credential
//! already cut out by the gateway. Query, headers and body are kept only while the approval is open ([`Kept`]): once it
//! is decided or expires the database drops them (migration 0141), and they never go to the audit log, a notification
//! or a log line.

use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::access_requests::{self, AccessRequestState as Asked};
use super::agent_reach::{admin_scope_limit_applies, environment_limit_applies};
use super::agent_sessions::{Said, session_of};
use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{InternalWriteErrors, ListErrors, WriteErrors};
use super::{Page, PageParams, Paged};
use crate::agent_rights::{self, AgentPeople};
use crate::app::AppState;
use crate::audit;
use crate::auth::{HumanSession, OrgBinding, ServiceOrgBinding};
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, Row};
use crate::problem::ApiError;
use crate::{authenticator, second_step};

/// A SQL condition: the limits document `$limits` asks a person first for what the approval `p` is about.
macro_rules! asks {
    ($limits:literal) => {
        concat!(
            "coalesce(CASE p.kind WHEN 'git_push' THEN ",
            $limits,
            " ->> 'git' LIKE 'approve%' WHEN 'database' THEN ",
            $limits,
            " ->> 'databases' = 'approve' WHEN 'ssh' THEN ",
            $limits,
            " ->> 'databases' = 'approve' WHEN 'cloud_credentials' THEN ",
            $limits,
            " ->> 'cloud' = 'approve' ELSE ",
            $limits,
            r#" @> '{"rules": [{"effect": "approve"}]}' END, false)"#
        )
    };
}

/// The keys `used.id` that the call of an approval `p` may use, for a `FROM`: the one it names, and the others of a
/// binding that has it, because a binding can combine keys of several environments and the gateway checks the limits
/// of each.
macro_rules! used_keys {
    () => {
        "(SELECT p.secret_id AS id UNION SELECT x.id FROM gateway_binding_defs b \
           JOIN secrets x ON x.org_id = b.org_id AND strpos(lower(b.spec::text), x.id::text) > 0 \
           WHERE b.org_id = p.org_id AND strpos(lower(b.spec::text), p.secret_id::text) > 0) used"
    };
}

/// A SQL condition on an approval `p` and its agent `a`: an owner or admin set a limit that asks first, on the agent, on
/// the environment of a key it uses or on a grant whose limits the gateway checks for one. Any such limit for this kind
/// of access counts, not only the one that held the call: an agent's own people could otherwise put a wider limit of
/// their own in front of it and approve that.
macro_rules! asked_by_admin {
    () => {
        concat!(
            "((a.limits_by_admin AND ",
            asks!("a.limits"),
            ") OR EXISTS (SELECT 1 FROM ",
            used_keys!(),
            " JOIN secrets s ON s.org_id = p.org_id AND s.id = used.id
               JOIN agent_grants g ON g.org_id = s.org_id
               JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id
               WHERE g.agent_id = p.agent_id AND g.limits_by_admin AND ",
            asks!("g.limits"),
            " AND ((g.secret_id = s.id AND g.mode = CASE p.kind WHEN 'cloud_credentials' THEN 'delegate' ELSE 'relay' END AND (g.expires_at IS NULL OR g.expires_at > now()))
                   OR ",
            admin_scope_limit_applies!(),
            ")) OR EXISTS (SELECT 1 FROM ",
            used_keys!(),
            " JOIN secrets s ON s.org_id = p.org_id AND s.id = used.id
               JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id WHERE ",
            environment_limit_applies!(),
            " AND ",
            asks!("e.agent_limits"),
            "))"
        )
    };
}

/// A SQL condition on an approval `p`: approvers were chosen for the environment of a key it uses.
macro_rules! routed {
    () => {
        concat!(
            "EXISTS (SELECT 1 FROM ",
            used_keys!(),
            " JOIN secrets s ON s.org_id = p.org_id AND s.id = used.id WHERE agent_calls_routed(s.environment_id))"
        )
    };
}

/// A SQL condition on an approval `p`: every key it uses is of an environment in the array `$mine`
/// ([`approver_environments`]). A binding can combine keys of several, and being chosen for one says nothing of another.
macro_rules! chosen {
    ($mine:literal) => {
        concat!(
            "(cardinality(",
            $mine,
            "::uuid[]) > 0 AND EXISTS (SELECT 1 FROM secrets s WHERE s.org_id = p.org_id AND s.id = p.secret_id \
               AND s.environment_id = ANY(",
            $mine,
            ")) AND NOT EXISTS (SELECT 1 FROM ",
            used_keys!(),
            " JOIN secrets s ON s.org_id = p.org_id AND s.id = used.id WHERE s.environment_id <> ALL(",
            $mine,
            ")))"
        )
    };
}

/// A SQL condition on an approval `p`: a key it uses is of a production environment.
macro_rules! in_production {
    () => {
        concat!(
            "EXISTS (SELECT 1 FROM ",
            used_keys!(),
            " JOIN secrets s ON s.org_id = p.org_id AND s.id = used.id \
               JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id WHERE e.production)"
        )
    };
}

/// The columns of an approval, its agent and key, then `FROM` and the joins (aliases `p`, `a`, `k`). `$mine` is the
/// parameter with the caller's [`approver_environments`], `$me` the caller's user id.
macro_rules! cols {
    ($mine:literal, $me:literal) => {
        concat!("p.id, p.agent_id, a.name AS agent_name, p.session_id, p.requested_by, p.secret_id, \
     a.owner_user_id, a.created_by, ", asked_by_admin!(), " AS asked_by_admin, ", routed!(), " AS routed, ", chosen!($mine), " AS chosen, agent_call_may_approve(p.id, ", $me, ") AS by_policy, votes.needed AS approvals_needed, votes.given AS approvals_given, k.name AS secret_name, p.preview::text AS preview, p.request_body::text AS request_body, p.target_sha256 IS NOT NULL AS has_target, ", in_production!(), " AS production, p.kind, p.state, p.approve_scope, p.decided_by, p.decided_at, \
     p.decision_note, p.pass_until, p.spent_at, p.expires_at, p.created_at \
     FROM agent_approvals p JOIN agents a ON a.org_id = p.org_id AND a.id = p.agent_id \
     LEFT JOIN secrets k ON k.org_id = p.org_id AND k.id = p.secret_id \
     CROSS JOIN LATERAL agent_call_approvals(p.id) AS votes")
    };
}

mod approvers;
mod held;
mod preview;

pub use approvers::*;
pub use held::*;
pub use preview::*;

/// Most approvals one agent may have open at once.
pub const MAX_OPEN_PER_AGENT: i64 = 20;
/// How long a held call waits for a person before the approval closes.
pub const OPEN_HOURS: i32 = 24;
/// How long a denial answers the same call again without a new approval.
pub const DENIED_MINUTES: i32 = 60;
/// The longest pass (minutes) for a connection that needs more than one approval.
const SHARED_PASS_MINUTES: i32 = 60;
/// How long an approval of one call can be used.
pub const CALL_PASS_MINUTES: i32 = 60;
/// How long an approval for a while lasts, at least and at most.
pub const RULE_PASS_MINUTES: std::ops::RangeInclusive<i32> = 15..=24 * 60;
/// Longest host or path kept in a preview.
const MAX_PREVIEW_PART: usize = 512;
/// Longest text of a body kept in a preview, in bytes.
const MAX_BODY_TEXT: usize = 4096;

/// Longest text of a query kept in a preview, in bytes.
const MAX_QUERY_TEXT: usize = 2048;
/// Longest header names and values kept in a preview together, in bytes.
const MAX_HEADERS_TEXT: usize = 4096;
/// Most headers kept in a preview.
const MAX_HEADERS: usize = 64;

fn is_false(b: &bool) -> bool {
    !*b
}

/// Most updates of one push kept in a preview.
const MAX_UPDATES: usize = 20;
/// Most push options, or things a cloud role may do, kept in a preview.
const MAX_LINES: usize = 20;
/// Longest name (a branch, a database, a role) kept in a preview, in bytes.
const MAX_NAME: usize = 255;

/// What an approval is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    /// One HTTP call.
    Http,
    /// The updates of one push.
    GitPush,
    /// A connection to a database.
    Database,
    /// Short-lived cloud credentials.
    CloudCredentials,
    /// Logins to an SSH server.
    Ssh,
}

impl ApprovalKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::GitPush => "git_push",
            Self::Database => "database",
            Self::CloudCredentials => "cloud_credentials",
            Self::Ssh => "ssh",
        }
    }

    fn parse(s: &str) -> Result<Self, sql::Error> {
        Ok(match s {
            "http" => Self::Http,
            "git_push" => Self::GitPush,
            "database" => Self::Database,
            "cloud_credentials" => Self::CloudCredentials,
            "ssh" => Self::Ssh,
            _ => return Err(sql::Error::Protocol("unknown approval kind".into())),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    Open,
    Approved,
    Denied,
    Expired,
}

impl ApprovalState {
    fn parse(s: &str) -> Result<Self, sql::Error> {
        Ok(match s {
            "open" => Self::Open,
            "approved" => Self::Approved,
            "denied" => Self::Denied,
            "expired" => Self::Expired,
            other => {
                return Err(sql::Error::Decode(
                    format!("unknown approval state {other}").into(),
                ));
            }
        })
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
        }
    }
}

/// What an approval lets through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApproveScope {
    /// That exact call, once, within an hour.
    Call,
    /// Any call to the same method, host and path that the same rule holds, until `pass_until`.
    Rule,
}

/// One action of an agent that waits, or waited, for a person's yes.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentApproval {
    pub id: Uuid,
    pub agent_id: Uuid,
    pub agent_name: String,
    /// The connection the call came from, when known.
    pub session_id: Option<Uuid>,
    /// The person of a user's agent, who is told the answer; none for an agent identity.
    pub requested_by: Option<Uuid>,
    /// The key the call would use.
    pub secret_id: Option<Uuid>,
    pub secret_name: Option<String>,
    pub kind: ApprovalKind,
    pub preview: CallPreview,
    pub state: ApprovalState,
    pub approve_scope: Option<ApproveScope>,
    pub decided_by: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub decided_at: Option<OffsetDateTime>,
    pub decision_note: String,
    /// Whether you may let this call through. The agent's own users may not where an owner or admin set a limit that
    /// asks first; they may still refuse.
    pub can_approve: bool,
    /// Users or groups were chosen to approve agents' calls in an environment whose key it uses: they do, or an owner or
    /// admin, and not the agent's own users.
    pub chosen_approvers: bool,
    /// How many users have to approve it before the call goes through.
    pub approvals_needed: i32,
    /// How many of them have.
    pub approvals_given: i32,
    /// Whether it can be approved for this once (`call`). A connection to a database or an SSH server is approved for a while instead.
    pub can_approve_once: bool,
    /// Whether it can be approved for a while (`rule`). A `DELETE` is approved one call at a time, and so are a push,
    /// cloud credentials for production and a call whose gateway did not say what it acts on.
    pub can_approve_for_a_while: bool,
    /// An approval lets calls through until then; one call is used once (`spent_at`).
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub pass_until: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub spent_at: Option<OffsetDateTime>,
    /// An open approval closes unanswered then.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
}

/// Whether an owner or admin set a limit that asks first for what this approval is about. Runs in the workspace's
/// transaction.
pub(crate) async fn is_asked_by_admin(
    c: &mut PgConnection,
    org_id: Uuid,
    approval_id: Uuid,
) -> Result<bool, sql::Error> {
    let asked: Option<bool> = sql::query_scalar(concat!(
        "SELECT ",
        asked_by_admin!(),
        " FROM agent_approvals p JOIN agents a ON a.org_id = p.org_id AND a.id = p.agent_id \
         WHERE p.org_id = $1 AND p.id = $2"
    ))
    .bind(org_id)
    .bind(approval_id)
    .fetch_optional(c)
    .await?;
    Ok(asked.unwrap_or(false))
}

fn utc(t: OffsetDateTime) -> OffsetDateTime {
    t.to_offset(time::UtcOffset::UTC)
}

fn approval_from_row(org: &OrgBinding, r: &sql::PgRow) -> Result<AgentApproval, sql::Error> {
    let preview: String = r.try_get("preview")?;
    let mut preview: CallPreview = serde_json::from_str(&preview).unwrap_or(CallPreview {
        method: String::new(),
        host: String::new(),
        path: String::new(),
        action: None,
        truncated: false,
        query: None,
        headers: Vec::new(),
        headers_truncated: false,
        body: None,
    });
    if let Some(column) = r.try_get::<Option<String>, _>("request_body")? {
        let kept = Kept::read(&column);
        preview.query = kept.query;
        preview.headers = kept.headers;
        preview.headers_truncated = kept.headers_truncated;
        preview.body = kept.body;
    }
    let scope: Option<String> = r.try_get("approve_scope")?;
    let terms = Terms::of(&preview, r.try_get("has_target")?, r.try_get("production")?);
    let people = AgentPeople {
        person: r.try_get("owner_user_id")?,
        registered_by: r.try_get("created_by")?,
    };
    let standing = Standing::of_row(r)?;
    Ok(AgentApproval {
        id: r.try_get("id")?,
        agent_id: r.try_get("agent_id")?,
        agent_name: r.try_get("agent_name")?,
        session_id: r.try_get("session_id")?,
        requested_by: r.try_get("requested_by")?,
        secret_id: r.try_get("secret_id")?,
        secret_name: r.try_get("secret_name")?,
        kind: ApprovalKind::parse(r.try_get("kind")?)?,
        preview,
        state: ApprovalState::parse(r.try_get("state")?)?,
        approve_scope: scope.map(|s| {
            if s == "rule" {
                ApproveScope::Rule
            } else {
                ApproveScope::Call
            }
        }),
        decided_by: r.try_get("decided_by")?,
        decided_at: r
            .try_get::<Option<OffsetDateTime>, _>("decided_at")?
            .map(utc),
        decision_note: r.try_get("decision_note")?,
        can_approve: standing.may_approve(org, &people),
        chosen_approvers: standing.routed,
        approvals_needed: r.try_get("approvals_needed")?,
        approvals_given: r.try_get("approvals_given")?,
        can_approve_once: terms.once,
        can_approve_for_a_while: terms.for_a_while,
        pass_until: r
            .try_get::<Option<OffsetDateTime>, _>("pass_until")?
            .map(utc),
        spent_at: r.try_get::<Option<OffsetDateTime>, _>("spent_at")?.map(utc),
        expires_at: utc(r.try_get("expires_at")?),
        created_at: utc(r.try_get("created_at")?),
    })
}

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ApprovalListParams {
    /// Only approvals in this state (`open`, `approved`, `denied`, `expired`).
    pub state: Option<String>,
    /// Only one agent's.
    pub agent_id: Option<Uuid>,
    /// Page size, 1 to 100 (default 50).
    pub limit: Option<u32>,
    /// Opaque cursor: the `next` value of the previous page.
    pub cursor: Option<String>,
}

#[utoipa::path(
    get,
    path = "/v1/agent-approvals",
    operation_id = "list_agent_approvals",
    tag = "agents",
    summary = "List agents' actions that wait for a person's yes",
    description = "Newest first. Workspace owners and admins see every agent's; anyone else sees the approvals of their own agents (the ones they connected or registered) and those they were chosen to approve. An open approval past its end is closed (`expired`) first.",
    params(ApprovalListParams),
    responses(
        (status = 200, description = "A page of approvals", body = Paged<AgentApproval>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(params): ApiQuery<ApprovalListParams>,
) -> Result<Json<Paged<AgentApproval>>, ApiError> {
    let page: Page = PageParams::of(params.limit, params.cursor.clone()).resolve()?;
    let wanted = params
        .state
        .as_deref()
        .map(|s| {
            ApprovalState::parse(s)
                .map_err(|_| ApiError::validation("unknown `state`"))
                .map(ApprovalState::as_str)
        })
        .transpose()?;
    let me = if org.has(Permission::AgentsView) {
        None
    } else {
        Some(org.user.ok_or_else(ApiError::forbidden)?)
    };
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                expire_due(&mut *c, org.org_id).await?;
                let mine = approver_environments(&mut *c, &org).await?;
                let rows = sql::query(concat!(
                    "SELECT ",
                    cols!("$6", "$7"),
                    " WHERE ($1::text IS NULL OR p.state = $1) AND ($2::uuid IS NULL OR p.agent_id = $2) \
                       AND ($3::uuid IS NULL OR a.owner_user_id = $3 OR a.created_by = $3 OR ",
                    chosen!("$6"),
                    ") AND ($4::uuid IS NULL OR p.id < $4) \
                     ORDER BY p.id DESC LIMIT $5"
                ))
                .bind(wanted)
                .bind(params.agent_id)
                .bind(me)
                .bind(page.after)
                .bind(page.fetch())
                .bind(&mine)
                .bind(org.user)
                .fetch_all(&mut *c)
                .await?;
                rows.iter()
                    .map(|r| approval_from_row(&org, r))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(ApiError::from)
            })
        })
        .await?;
    Ok(Json(Paged::new(rows, page, |a| a.id)))
}

/// A person's yes.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ApproveInput {
    /// `call` (default): this exact call, once, within an hour. `rule`: any call to the same method, host and path that the same rule holds, for `hours` or `minutes`; not for a `DELETE`.
    #[serde(default)]
    pub scope: Option<ApproveScope>,
    /// For `rule`: 1 to 24 hours (default 1).
    #[serde(default)]
    pub hours: Option<u8>,
    /// For `rule`, instead of `hours`: 15 to 1440 minutes.
    #[serde(default)]
    #[schema(minimum = 15, maximum = 1440)]
    pub minutes: Option<u16>,
    #[serde(default)]
    #[schema(max_length = 500)]
    pub note: Option<String>,
}

/// A person's no.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DenyInput {
    #[serde(default)]
    #[schema(max_length = 500)]
    pub note: Option<String>,
}

/// Whether a call of this method removes something: approved one call at a time.
fn deletes(method: &str) -> bool {
    method == "DELETE"
}

/// For a user with two-factor authentication on (their own setting, an authenticator app, or a code this sign-in
/// already took): `Err` unless they entered a code in the last few minutes. Anyone else is not asked.
pub(super) async fn fresh_code(state: &AppState, session: &HumanSession) -> Result<(), ApiError> {
    let on = session.email_code_on
        || second_step::is_proven(state.db(), session.user_id, session.sign_in).await?
        || authenticator::is_on(state, session.user_id).await?;
    if on {
        second_step::require_step_up(state, session).await
    } else {
        Ok(())
    }
}

pub(super) fn note_of(note: Option<String>) -> Result<String, ApiError> {
    let note = note.unwrap_or_default();
    if note.chars().count() > 500 || note.chars().any(|c| c.is_control() && c != '\n') {
        return Err(ApiError::validation("`note` is at most 500 characters"));
    }
    Ok(note)
}

/// Decides one open approval: `None` scope denies. `code` is what [`fresh_code`] said, for an approval that asks for
/// one.
async fn decide(
    state: AppState,
    org: OrgBinding,
    approval_id: Uuid,
    scope: Option<(ApproveScope, i32)>,
    code: Result<(), ApiError>,
    note: String,
) -> Result<Json<AgentApproval>, ApiError> {
    let approval = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                expire_due(&mut *c, org.org_id).await?;
                let found: Option<(Uuid, String, String, bool, bool)> = sql::query_as(concat!(
                    "SELECT p.agent_id, p.state, p.preview::text, p.target_sha256 IS NOT NULL, ",
                    in_production!(),
                    " FROM agent_approvals p WHERE p.id = $1 FOR UPDATE OF p",
                ))
                .bind(approval_id)
                .fetch_optional(&mut *c)
                .await?;
                let (agent_id, current, preview, has_target, production) =
                    found.ok_or_else(ApiError::not_found)?;
                let preview: CallPreview = serde_json::from_str(&preview)
                    .map_err(|_| ApiError::bare(crate::problem::Kind::Internal))?;
                let terms = Terms::of(&preview, has_target, production);
                let people = if Standing::read(c, &org, approval_id).await?.chosen {
                    agent_rights::agent_people(c, agent_id)
                        .await?
                        .ok_or_else(ApiError::not_found)?
                } else {
                    agent_rights::require_own_agent(c, &org, agent_id, Permission::AgentsApprove)
                        .await?
                };
                if scope.is_some() {
                    // Limits being set and approvers being chosen right now count: see `end_own_passes`,
                    // `end_environment_passes` and `end_passes_after_choosing`.
                    sql::query(concat!(
                        "SELECT 1 FROM environments e WHERE e.id IN (SELECT s.environment_id FROM agent_approvals p, \
                         LATERAL ",
                        used_keys!(),
                        " JOIN secrets s ON s.id = used.id WHERE p.id = $1 AND s.org_id = p.org_id) \
                         ORDER BY e.id FOR SHARE OF e"
                    ))
                    .bind(approval_id)
                    .fetch_all(&mut *c)
                    .await?;
                    sql::query("SELECT 1 FROM agents WHERE id = $1 FOR SHARE")
                        .bind(agent_id)
                        .fetch_optional(&mut *c)
                        .await?;
                    let standing = Standing::read(c, &org, approval_id).await?;
                    if !standing.may_approve(&org, &people) {
                        return Err(ApiError::new(
                            crate::problem::Kind::Forbidden,
                            if !standing.by_policy {
                                "This environment's approval policy does not take your approval of this call now: you gave it already, or others approve this step."
                            } else if standing.routed {
                                "Approvers were chosen for the environment this call uses, so one of them, or a workspace owner or admin, approves it."
                            } else {
                                "A workspace owner or admin set a limit that asks first on this agent, so someone other than its own user approves this call."
                            },
                        ));
                    }
                }
                if current != "open" {
                    return Err(ApiError::new(
                        crate::problem::Kind::Conflict,
                        "this approval is no longer open",
                    ));
                }
                match scope {
                    Some((ApproveScope::Rule, _)) if !terms.for_a_while => {
                        return Err(ApiError::validation(
                            "this can be approved once, not for a while",
                        ));
                    }
                    Some((ApproveScope::Call, _)) if !terms.once => {
                        return Err(ApiError::validation(
                            "a connection to a database or an SSH server is approved for a while: send `scope` `rule`",
                        ));
                    }
                    Some(_) if terms.code => code?,
                    _ => {}
                }
                // With a policy, one of the approvals it asks for: the call goes through with the last.
                let mut complete = true;
                let mut note = note;
                if let Some((scope, minutes)) = scope {
                    let needed: i32 =
                        sql::query_scalar("SELECT needed FROM agent_call_approvals($1)")
                            .bind(approval_id)
                            .fetch_one(&mut *c)
                            .await?;
                    // Each approver chooses the terms, so the last one's may not be wider than what the others meant.
                    if needed > 1
                        && scope == ApproveScope::Rule
                        && (terms.once || minutes > SHARED_PASS_MINUTES)
                    {
                        return Err(ApiError::validation(if terms.once {
                            "this needs more than one approval, so it is approved once, not for a while"
                        } else {
                            "this needs more than one approval, so it is approved for an hour at most"
                        }));
                    }
                    let given =
                        sql::query("SELECT complete, notes FROM agent_call_approve($1, $2, $3)")
                            .bind(approval_id)
                            .bind(org.user)
                            .bind(&note)
                            .fetch_one(&mut *c)
                            .await?;
                    complete = given.try_get("complete")?;
                    note = given.try_get("notes")?;
                }
                if complete {
                    let (state_to, scope_text, minutes, decision) = match scope {
                        Some((ApproveScope::Call, m)) => ("approved", Some("call"), m, "approved"),
                        Some((ApproveScope::Rule, m)) => ("approved", Some("rule"), m, "approved"),
                        None => ("denied", None, 0, "denied"),
                    };
                    sql::query(
                        "UPDATE agent_approvals SET state = $2, approve_scope = $3, decided_by = $4, decided_at = now(), \
                           decision_note = $5, \
                           pass_until = CASE WHEN $3::text IS NULL THEN NULL ELSE now() + make_interval(mins => $6) END \
                         WHERE id = $1",
                    )
                    .bind(approval_id)
                    .bind(state_to)
                    .bind(scope_text)
                    .bind(org.user)
                    .bind(&note)
                    .bind(minutes)
                    .execute(&mut *c)
                    .await?;
                    let event =
                        audit::agent_approval_decided(org.actor(), agent_id, approval_id, decision);
                    audit::append(c, org.org_id, &event).await?;
                } else {
                    let event = audit::agent_approval_given(org.actor(), agent_id, approval_id);
                    audit::append(c, org.org_id, &event).await?;
                }
                let mine = approver_environments(&mut *c, &org).await?;
                let row = sql::query(concat!("SELECT ", cols!("$2", "$3"), " WHERE p.id = $1"))
                    .bind(approval_id)
                    .bind(&mine)
                    .bind(org.user)
                    .fetch_one(&mut *c)
                    .await?;
                Ok::<_, ApiError>(approval_from_row(&org, &row)?)
            })
        })
        .await?;
    tracing::info!(approval_id = %approval_id, state = approval.state.as_str(), "agent approval decided");
    Ok(Json(approval))
}

#[utoipa::path(
    post,
    path = "/v1/agent-approvals/{approval_id}/approve",
    operation_id = "approve_agent_approval",
    tag = "agents",
    summary = "Let an agent's held call through",
    description = "`call` lets that exact call through once, within an hour; `rule` lets any call to the same method, host and path that the same rule holds through for `hours` (1 to 24) or `minutes` (15 to 1440); a `DELETE` is approved one call at a time (`can_approve_for_a_while`). Approving a `DELETE` in a production environment takes a code entered in the last 10 minutes from a user with two-factor authentication on (`403` step-up-required). The agent calls again. Workspace owners and admins, and the agent's own users: the people who may change its limits. Where an owner or admin set a limit that asks first, the agent's own users may not (`403`, see `can_approve`). Where approvers were chosen (`chosen_approvers`), they may in place of the agent's own users. Where an approval policy asks for several approvals (`approvals_needed`), each user gives one and the answer stays `open` until the last, whose `scope` and time hold; such an approval lasts an hour at most. `409` when it is no longer open.",
    params(("approval_id" = Uuid, Path, description = "Approval id")),
    request_body = ApproveInput,
    responses(
        (status = 200, description = "The approval, approved", body = AgentApproval),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn approve(
    State(state): State<AppState>,
    org: OrgBinding,
    session: Option<HumanSession>,
    ApiPath(approval_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<ApproveInput>,
) -> Result<Json<AgentApproval>, ApiError> {
    let scope = input.scope.unwrap_or(ApproveScope::Call);
    let minutes = match (scope, input.hours, input.minutes) {
        (ApproveScope::Call, None, None) => CALL_PASS_MINUTES,
        (ApproveScope::Call, ..) => {
            return Err(ApiError::validation(
                "`hours` and `minutes` are for `rule` only",
            ));
        }
        (ApproveScope::Rule, Some(_), Some(_)) => {
            return Err(ApiError::validation("give `hours` or `minutes`, not both"));
        }
        (ApproveScope::Rule, None, Some(m)) => i32::from(m),
        (ApproveScope::Rule, hours, None) => i32::from(hours.unwrap_or(1)) * 60,
    };
    if !RULE_PASS_MINUTES.contains(&minutes) {
        return Err(ApiError::validation(
            "`hours` is 1 to 24, or `minutes` 15 to 1440",
        ));
    }
    let note = note_of(input.note)?;
    // Read before the transaction, and answered only for an approval that asks for it.
    let code = match &session {
        Some(s) => fresh_code(&state, s).await,
        None if org.dev => Ok(()),
        None => Err(ApiError::forbidden()),
    };
    decide(state, org, approval_id, Some((scope, minutes)), code, note).await
}

#[utoipa::path(
    post,
    path = "/v1/agent-approvals/{approval_id}/deny",
    operation_id = "deny_agent_approval",
    tag = "agents",
    summary = "Refuse an agent's held call",
    description = "The same call is refused for an hour without a new approval. Workspace owners and admins, the agent's own users and the users chosen to approve its calls. `409` when it is no longer open.",
    params(("approval_id" = Uuid, Path, description = "Approval id")),
    request_body = DenyInput,
    responses(
        (status = 200, description = "The approval, denied", body = AgentApproval),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn deny(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(approval_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<DenyInput>,
) -> Result<Json<AgentApproval>, ApiError> {
    let note = note_of(input.note)?;
    decide(state, org, approval_id, None, Ok(()), note).await
}

#[cfg(test)]
mod tests;
