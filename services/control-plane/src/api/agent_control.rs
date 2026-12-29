//! What a person does about agents from the console (T8): the sessions the gateway reported,
//! revoking them, blocking one agent, and the org-wide pause.
//!
//! Every write appends its ledger event in the same tenant transaction, so a change and its
//! record commit together. Any member of the org may act (the same authorization as revoking a
//! grant); the actor is the signed-in person, or the dev-auth service under the dev-only org
//! header. The gateway enforces a revoke, block or pause on its next read of
//! `GET /internal/v1/agent-access`, within 10 seconds.
//!
//! Ids, a kind, a slug, times, a call count and (for owners and admins) the caller's address and
//! `User-Agent`: never a token, its `jti`, a secret value or an upstream address.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::members::{Standing, above, may_act_on};
use super::responses::{ReadErrors, WriteErrors};
use super::utc;
use crate::agent_rights;
use crate::app::AppState;
use crate::audit;
use crate::auth::{OrgBinding, OrgRole};
use crate::authz::Permission;
use crate::authz::roles::Roles;
use crate::db::sql::{self, Row};
use crate::problem::ApiError;
use crate::public_id::Kind as PublicKind;

/// Ended sessions stay listed for a day, so a call made a while ago still shows which session
/// made it.
const RECENT_SECONDS: i64 = 24 * 60 * 60;
/// Most sessions listed at once; an org with more sees the most recently active.
const MAX_LISTED: i64 = 500;
/// The longest timed block; longer is "until unblocked".
const MAX_BLOCK: Duration = Duration::days(366);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum SessionState {
    /// Unrevoked, and used in the last 15 minutes: as long as a token lives.
    Live,
    /// Not used for longer. It is live again when the agent goes on with the conversation.
    Ended,
    Revoked,
}

/// One thing a session used.
#[derive(Debug, Serialize, ToSchema)]
pub struct SessionUsed {
    /// `http`, `git`, `aws`, `pg` or `mcp`.
    pub kind: String,
    /// The secret's public id, `agent` for the agent MCP endpoint, or `unknown` for a secret that is gone.
    pub slug: String,
}

/// One agent session: one conversation of the agent, however often it signed in or started again. Live, or ended in the
/// last day.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentSession {
    /// The session's public id (`se_` and 14 characters).
    pub id: String,
    pub agent_id: Uuid,
    pub agent_name: String,
    /// The agent's own id of the conversation, the same as in its recordings. `null` when the agent did not say it:
    /// then this is what it did with one token.
    #[schema(required = true)]
    pub conversation: Option<String>,
    /// What it used so far, in the order first used: at most 16. The session's actions are its audit events.
    pub used: Vec<SessionUsed>,
    pub state: SessionState,
    /// It is live, but its agent (or its person's agents) is blocked for now: the gateway refuses it until the block
    /// ends.
    pub blocked: bool,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub last_seen_at: OffsetDateTime,
    /// When it was revoked, or last used when it is not live any more; `null` while live.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub ended_at: Option<OffsetDateTime>,
    /// Calls the gateway counted in this session.
    pub calls: i64,
    /// The caller's address on the last call. `null` unless the reader is a workspace owner or
    /// admin.
    #[schema(required = true)]
    pub ip: Option<String>,
    /// The caller's `User-Agent` on the last call. `null` unless the reader is a workspace owner
    /// or admin.
    #[schema(required = true)]
    pub user_agent: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AgentSessionList {
    pub items: Vec<AgentSession>,
}

/// Which sessions to list.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SessionFilter {
    /// The agent's own id of a conversation, as in its recordings: only its sessions, however long ago they ended. There
    /// is more than one when the agent went on after one was revoked.
    #[serde(default)]
    pub conversation: Option<String>,
}

/// Which sessions a read is for.
enum Wanted {
    /// Those seen in the last day.
    Recent,
    /// The one with this public id.
    One(String),
    /// Those of this conversation.
    Conversation(String),
}

/// The org's sessions seen in the last day, most recently seen first, or all of one conversation. A member sees only the
/// sessions of their own agents (the agents they connected or registered); owners and admins see
/// every session.
#[utoipa::path(
    get,
    path = "/v1/agent-sessions",
    operation_id = "list_agent_sessions",
    tag = "agents",
    summary = "List agent sessions",
    params(SessionFilter),
    responses(
        (status = 200, description = "OK", body = AgentSessionList),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn sessions(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(filter): ApiQuery<SessionFilter>,
) -> Result<Json<AgentSessionList>, ApiError> {
    let wanted = filter
        .conversation
        .map_or(Wanted::Recent, Wanted::Conversation);
    let items = read_sessions(&state, org, wanted).await?;
    Ok(Json(AgentSessionList { items }))
}

/// One session, however long ago it ended: the session page's header. Its actions are the audit
/// events tagged with its id (`GET /v1/audit/events?session=<id>`). A member reads only the
/// sessions of their own agents; any other session is a `404`.
#[utoipa::path(
    get,
    path = "/v1/agent-sessions/{session_id}",
    operation_id = "get_agent_session",
    tag = "agents",
    summary = "Get one agent session",
    params(("session_id" = String, Path, description = "The session's public id")),
    responses(
        (status = 200, description = "OK", body = AgentSession),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn session(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(session_id): ApiPath<String>,
) -> Result<Json<AgentSession>, ApiError> {
    if !PublicKind::Session.is(&session_id) {
        return Err(ApiError::not_found());
    }
    read_sessions(&state, org, Wanted::One(session_id))
        .await?
        .into_iter()
        .next()
        .map(Json)
        .ok_or_else(ApiError::not_found)
}

/// The sessions the caller may see. One that is named, itself or by its conversation, is read at any age.
async fn read_sessions(
    state: &AppState,
    org: OrgBinding,
    wanted: Wanted,
) -> Result<Vec<AgentSession>, ApiError> {
    let network = org.has(Permission::AgentsView);
    let (one, conversation) = match wanted {
        Wanted::Recent => (None, None),
        Wanted::One(id) => (Some(id), None),
        Wanted::Conversation(id) => (None, Some(id)),
    };
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                // `NULL` for a workspace manager: every agent.
                let own: Option<Vec<String>> = if org.has(Permission::AgentsView) {
                    None
                } else {
                    let me = org.user.ok_or_else(ApiError::forbidden)?;
                    Some(agent_rights::own_agent_refs(c, me).await?)
                };
                let rows = sql::query(concat!(
                    // A slug that is a secret's uuid is shown as its public id, or `unknown` once it names no row.
                    "SELECT s.public_id, s.agent_id, a.name AS agent_name, \
                     ARRAY(SELECT split_part(u, ':', 1) || ':' || CASE \
                       WHEN split_part(u, ':', 2) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' \
                       THEN coalesce((SELECT p.public_id FROM public_ids p WHERE p.id = split_part(u, ':', 2)::uuid), \
                                     'unknown') \
                       ELSE split_part(u, ':', 2) END \
                       FROM unnest(s.used) WITH ORDINALITY AS x(u, n) ORDER BY n) AS used, \
                     s.conversation, s.started_at, \
                     s.last_seen_at, s.revoked_at, s.calls, s.ip, s.user_agent, \
                     s.last_seen_at > now() - interval '15 minutes' AS live, ",
                    super::agent_reach::agent_blocked!(),
                    " AS blocked \
                     FROM agent_sessions s \
                     JOIN agents a ON a.org_id = s.org_id AND a.id = s.agent_id \
                     WHERE ($4::text IS NULL AND $5::text IS NULL \
                              AND s.last_seen_at > now() - make_interval(secs => $1) \
                            OR s.public_id = $4 OR s.conversation = $5) \
                       AND ($3::text[] IS NULL OR 'agent:' || s.agent_id = ANY($3)) \
                       AND ($4::text IS NOT NULL OR NOT ",
                    // The list leaves out a removed member's agents (the gateway refuses them), so
                    // their sessions leave the live counts; the session page still opens by id.
                    agent_rights::agent_person_left!(),
                    ") ORDER BY s.last_seen_at DESC, s.id LIMIT $2",
                ))
                .bind(RECENT_SECONDS as f64)
                .bind(MAX_LISTED)
                .bind(own)
                .bind(one)
                .bind(conversation)
                .fetch_all(c)
                .await?;
                rows.iter()
                    .map(|r| {
                        let started_at = utc(r, "started_at")?;
                        let last_seen_at = utc(r, "last_seen_at")?;
                        let revoked_at = r
                            .try_get::<Option<OffsetDateTime>, _>("revoked_at")?
                            .map(|t| t.to_offset(time::UtcOffset::UTC));
                        let (state, ended_at) = match revoked_at {
                            Some(at) => (SessionState::Revoked, Some(at)),
                            None if r.try_get("live")? => (SessionState::Live, None),
                            None => (SessionState::Ended, Some(last_seen_at)),
                        };
                        let (ip, user_agent) = if network {
                            (r.try_get("ip")?, r.try_get("user_agent")?)
                        } else {
                            (None, None)
                        };
                        Ok(AgentSession {
                            id: r.try_get("public_id")?,
                            agent_id: r.try_get("agent_id")?,
                            agent_name: r.try_get("agent_name")?,
                            conversation: r.try_get("conversation")?,
                            used: r
                                .try_get::<Vec<String>, _>("used")?
                                .into_iter()
                                .map(|u| {
                                    let (kind, slug) = u.split_once(':').unwrap_or((&u, ""));
                                    SessionUsed {
                                        kind: kind.to_owned(),
                                        slug: slug.to_owned(),
                                    }
                                })
                                .collect(),
                            state,
                            blocked: state == SessionState::Live && r.try_get("blocked")?,
                            started_at,
                            last_seen_at,
                            ended_at,
                            calls: r.try_get("calls")?,
                            ip,
                            user_agent,
                        })
                    })
                    .collect::<sql::Result<Vec<_>>>()
                    .map_err(ApiError::from)
            })
        })
        .await
}

/// Revokes the session: every token it was used with is refused, live or ended. The agent may sign in again, which starts a new session. A session that is
/// already revoked or unknown is a `404`.
#[utoipa::path(
    post,
    path = "/v1/agent-sessions/{session_id}/revoke",
    operation_id = "revoke_agent_session",
    tag = "agents",
    summary = "Revoke an agent session",
    params(("session_id" = String, Path, description = "The session's public id")),
    responses(
        (status = 204, description = "Revoked"),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn revoke(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(session_id): ApiPath<String>,
) -> Result<StatusCode, ApiError> {
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let session_id = PublicKind::Session.resolve(c, &session_id).await?;
                let agent_id: Uuid = sql::query_scalar(
                    "SELECT agent_id FROM agent_sessions WHERE id = $1 AND revoked_at IS NULL",
                )
                .bind(session_id)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                agent_rights::require_own_agent(c, &org, agent_id, Permission::AgentsStop).await?;
                sql::query(
                    "UPDATE agent_sessions SET revoked_at = now(), revoked_by = $2 \
                     WHERE id = $1 AND revoked_at IS NULL",
                )
                .bind(session_id)
                .bind(org.user)
                .execute(&mut *c)
                .await?;
                let event = audit::session_revoked(org.actor(), agent_id, session_id);
                audit::append(c, org.org_id, &event).await?;
                Ok::<_, ApiError>(StatusCode::NO_CONTENT)
            })
        })
        .await
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RevokedSessions {
    pub revoked: i64,
}

/// Revokes every live session of the org, and every token made before now: the gateway goes by the time of the event
/// ([`super::agent_sessions::AgentAccess::revoked_before`]). The agents keep their grants, so a fresh token opens a
/// new session: to stop them, pause them.
#[utoipa::path(
    post,
    path = "/v1/agent-sessions/revoke-all",
    operation_id = "revoke_all_agent_sessions",
    tag = "agents",
    summary = "Revoke every live agent session",
    responses(
        (status = 200, description = "How many sessions were revoked", body = RevokedSessions),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn revoke_all(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<RevokedSessions>, ApiError> {
    org.require(Permission::AgentsStop)?;
    let revoked = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let n = sql::query(
                    "UPDATE agent_sessions SET revoked_at = now(), revoked_by = $1 \
                     WHERE revoked_at IS NULL AND last_seen_at > now() - interval '15 minutes'",
                )
                .bind(org.user)
                .execute(&mut *c)
                .await?
                .rows_affected();
                let revoked = i64::try_from(n).unwrap_or(i64::MAX);
                let event = audit::sessions_revoked(org.actor(), org.org_id, revoked);
                audit::append(c, org.org_id, &event).await?;
                Ok::<_, ApiError>(revoked)
            })
        })
        .await?;
    Ok(Json(RevokedSessions { revoked }))
}

/// Whether every agent of the org is stopped, and by what.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentPause {
    /// True while any hold stops agents.
    pub paused: bool,
    /// The holds that stop agents now, oldest first: an admin's pause (`admin.*`), a billing
    /// suspension, a security quarantine.
    pub held_by: Vec<crate::holds::Hold>,
    /// Whether an owner or admin can resume the agents: true when every hold that stops them is an
    /// admin hold. False when nothing stops them, or when a hold of a service (billing, security)
    /// does, which only that service lifts.
    pub can_resume: bool,
}

impl AgentPause {
    fn of(holds: &crate::holds::Holds) -> Self {
        let held_by: Vec<crate::holds::Hold> = holds
            .0
            .iter()
            .filter(|h| h.stops.iter().any(|s| s == crate::holds::stop::AGENTS))
            .cloned()
            .collect();
        Self {
            paused: !held_by.is_empty(),
            can_resume: !held_by.is_empty()
                && held_by.iter().all(|h| crate::holds::is_admin_key(&h.key)),
            held_by,
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewAgentPause {
    pub paused: bool,
}

#[utoipa::path(
    get,
    path = "/v1/orgs/current/agent-pause",
    operation_id = "get_agent_pause",
    tag = "agents",
    summary = "Whether every agent of the org is paused",
    responses(
        (status = 200, description = "OK", body = AgentPause),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn pause(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<AgentPause>, ApiError> {
    let pause = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let holds = crate::holds::active(c, org.org_id).await?;
                Ok::<_, ApiError>(AgentPause::of(&holds))
            })
        })
        .await?;
    Ok(Json(pause))
}

/// Pauses or resumes every agent. Setting the current value records nothing.
///
/// Resuming takes `agents` out of every admin hold (`admin.*`) that stops them: a hold that
/// stopped only agents is lifted, one that also stops changes or relays keeps those. While a
/// service's hold (a billing suspension, a security quarantine) stops agents, resuming changes
/// nothing and answers `423 workspace-held` with that hold's reason.
#[utoipa::path(
    put,
    path = "/v1/orgs/current/agent-pause",
    operation_id = "set_agent_pause",
    tag = "agents",
    summary = "Pause or resume every agent of the org. Workspace owners and admins.",
    description = "Resuming takes `agents` out of every admin hold (`admin.*`) that stops them: a hold that stopped only agents is lifted, one that also stops changes or relays keeps those. While a service's hold (billing, security) stops agents, resuming changes nothing and answers `423` with that hold's reason. The answer is the state after the change.",
    request_body = NewAgentPause,
    responses(
        (status = 200, description = "OK", body = AgentPause),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn set_pause(
    State(state): State<AppState>,
    org: OrgBinding,
    input: Result<ApiJson<NewAgentPause>, ApiError>,
) -> Result<Json<AgentPause>, ApiError> {
    org.require(Permission::AgentsStop)?;
    let ApiJson(input) = input?;
    let paused = input.paused;
    // Lifting a pause undoes a safety stop, so it takes more than stopping does.
    if !paused {
        org.require(Permission::HoldsManage)?;
    }
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                // The pause is the workspace's `admin.agents` hold (crate::holds).
                let changed = if paused {
                    crate::holds::place(
                        c,
                        org.org_id,
                        crate::holds::key::ADMIN_AGENTS,
                        &[crate::holds::stop::AGENTS],
                        "An admin paused every agent of this workspace.",
                        org.actor(),
                    )
                    .await?
                } else {
                    crate::holds::resume_agents(c, org.org_id, org.actor()).await?
                };
                if changed {
                    let event = audit::agents_paused(org.actor(), org.org_id, paused);
                    audit::append(c, org.org_id, &event).await?;
                }
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    state.forget_holds(org.org_id);
    pause(State(state), org).await
}

/// The block's end from its body: a time, an interval from now, or never.
fn block_end(
    input: Result<ApiJson<NewAgentBlock>, ApiError>,
    now: OffsetDateTime,
) -> Result<(Option<OffsetDateTime>, Option<&'static str>), ApiError> {
    let ApiJson(input) = input?;
    Ok(match input.end(now)? {
        BlockEnd::At(at) => (Some(at), None),
        BlockEnd::In(interval) => (None, Some(interval)),
        BlockEnd::Never => (None, None),
    })
}

/// How long a block lasts: an hour, a day, or until someone unblocks the agent.
#[derive(Debug, Clone, Copy, Deserialize, ToSchema)]
pub enum BlockDuration {
    #[serde(rename = "1h")]
    Hour,
    #[serde(rename = "24h")]
    Day,
    #[serde(rename = "indefinite")]
    Indefinite,
}

/// A block: a `duration`, or an `until` time of your own (in the future, at most a year away).
/// Exactly one of the two.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewAgentBlock {
    pub duration: Option<BlockDuration>,
    /// RFC 3339, with an offset.
    #[schema(format = DateTime)]
    pub until: Option<String>,
}

/// An agent's block. While `blocked`, the gateway refuses its every request (its tokens already
/// handed out included) within 10 seconds; it keeps its sign-in and resumes on its own at
/// `until`. `until` is `null` for a block that lasts until someone unblocks the agent, and when
/// it is not blocked.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentBlock {
    pub blocked: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub until: Option<OffsetDateTime>,
}

/// Whether a block in force stays when another is placed over it: one that somebody else (`$by` is not `$me`) set,
/// for a caller without `holds.manage` (`$lifts`). It then only gets longer, and stays theirs to lift. An API key
/// (`$key`) keeps every block, its own user's too: an agent that got hold of the key must not end its own block.
macro_rules! kept_block {
    ($until:literal, $by:literal, $me:literal, $lifts:literal, $key:literal) => {
        concat!(
            "(NOT ",
            $lifts,
            "::boolean AND ",
            $until,
            " > now() AND (",
            $key,
            "::boolean OR ",
            $by,
            " IS DISTINCT FROM ",
            $me,
            "::uuid))"
        )
    };
}

/// What the block's end is set to.
enum BlockEnd {
    At(OffsetDateTime),
    In(&'static str),
    Never,
}

impl NewAgentBlock {
    fn end(&self, now: OffsetDateTime) -> Result<BlockEnd, ApiError> {
        match (self.duration, self.until.as_deref()) {
            (Some(BlockDuration::Hour), None) => Ok(BlockEnd::In("1 hour")),
            (Some(BlockDuration::Day), None) => Ok(BlockEnd::In("24 hours")),
            (Some(BlockDuration::Indefinite), None) => Ok(BlockEnd::Never),
            (None, Some(until)) => {
                let at = OffsetDateTime::parse(until, &Rfc3339)
                    .map_err(|_| ApiError::validation("`until` must be an RFC 3339 time"))?;
                if at <= now || at - now > MAX_BLOCK {
                    return Err(ApiError::validation(
                        "`until` must be in the future and at most a year away",
                    ));
                }
                Ok(BlockEnd::At(at))
            }
            _ => Err(ApiError::validation("give either `duration` or `until`")),
        }
    }
}

/// Blocks one agent for an hour, a day, until a time of the caller's choice, or until someone
/// unblocks it. The gateway refuses its every call, live sessions included, with "blocked". The agent
/// keeps its sign-in and its sessions, so it works again when the block ends, with nothing to redo;
/// revoke a session to end it for good. Blocking
/// again replaces the end of the block; a block someone else set takes `holds.manage` to shorten, as
/// it does to lift. An unknown agent is a `404`.
#[utoipa::path(
    put,
    path = "/v1/agents/{agent_id}/block",
    operation_id = "block_agent",
    tag = "agents",
    summary = "Block an agent",
    params(("agent_id" = Uuid, Path, description = "Agent id")),
    request_body = NewAgentBlock,
    responses(
        (status = 200, description = "OK", body = AgentBlock),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn block(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(agent_id): ApiPath<Uuid>,
    input: Result<ApiJson<NewAgentBlock>, ApiError>,
) -> Result<Json<AgentBlock>, ApiError> {
    // The body is checked after who may block: a member who may not gets 403, never 400.
    let now = OffsetDateTime::now_utc();
    let roles = state.roles().clone();
    let by_key = org.held.key().is_some();
    let until = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let people =
                    agent_rights::require_own_agent(c, &org, agent_id, Permission::AgentsStop)
                        .await?;
                // One by one or all at once, blocking a user's agents follows the same rule.
                if let Some(person) = people.person.filter(|p| Some(*p) != org.user)
                    && org.role == Some(OrgRole::Member)
                {
                    require_manages_member(c, &roles, &org, person).await?;
                }
                let (at, interval) = block_end(input, now)?;
                let row = sql::query(concat!(
                    "UPDATE agents a SET \
                       blocked_until = CASE WHEN ", kept_block!("a.blocked_until", "a.blocked_by", "$4", "$5", "$6"), " THEN GREATEST(a.blocked_until, n.until) ELSE n.until END, \
                       blocked_by = CASE WHEN ", kept_block!("a.blocked_until", "a.blocked_by", "$4", "$5", "$6"), " THEN a.blocked_by ELSE $4 END \
                     FROM (SELECT CASE WHEN $2::timestamptz IS NOT NULL THEN $2 \
                       WHEN $3::text IS NOT NULL THEN now() + $3::interval \
                       ELSE 'infinity'::timestamptz END AS until) n \
                     WHERE a.id = $1 \
                     RETURNING CASE WHEN isfinite(a.blocked_until) THEN a.blocked_until END AS until",
                ))
                .bind(agent_id)
                .bind(at)
                .bind(interval)
                .bind(org.user)
                .bind(org.has(Permission::HoldsManage))
                .bind(by_key)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let until = row
                    .try_get::<Option<OffsetDateTime>, _>("until")?
                    .map(|t| t.to_offset(time::UtcOffset::UTC));
                let event = audit::agent_blocked(org.actor(), agent_id, true);
                audit::append(c, org.org_id, &event).await?;
                Ok::<_, ApiError>(until)
            })
        })
        .await?;
    Ok(Json(AgentBlock {
        blocked: true,
        until,
    }))
}

/// Ends a block now. An agent that is not blocked records nothing.
#[utoipa::path(
    delete,
    path = "/v1/agents/{agent_id}/block",
    operation_id = "unblock_agent",
    tag = "agents",
    summary = "Unblock an agent",
    params(("agent_id" = Uuid, Path, description = "Agent id")),
    responses(
        (status = 200, description = "OK", body = AgentBlock),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn unblock(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(agent_id): ApiPath<Uuid>,
) -> Result<Json<AgentBlock>, ApiError> {
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                agent_rights::require_own_agent(c, &org, agent_id, Permission::AgentsStop).await?;
                // A member lifts only a block they set themselves on their own agent: a block an
                // owner or admin set stays until one of them lifts it.
                if !org.has(Permission::HoldsManage) {
                    // Outer `None`: not blocked. Inner `None`: blocked by the dev header.
                    let block: Option<Option<Uuid>> = sql::query_scalar(
                        "SELECT blocked_by FROM agents WHERE id = $1 AND blocked_until > now()",
                    )
                    .bind(agent_id)
                    .fetch_optional(&mut *c)
                    .await?;
                    if block.is_some_and(|by| by.is_none() || by != org.user) {
                        return Err(org.refused(Permission::HoldsManage, ApiError::forbidden()));
                    }
                }
                let changed = sql::query(
                    "UPDATE agents SET blocked_until = NULL, blocked_by = NULL \
                     WHERE id = $1 AND blocked_until > now()",
                )
                .bind(agent_id)
                .execute(&mut *c)
                .await?
                .rows_affected();
                if changed > 0 {
                    let event = audit::agent_blocked(org.actor(), agent_id, false);
                    audit::append(c, org.org_id, &event).await?;
                }
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(Json(AgentBlock {
        blocked: false,
        until: None,
    }))
}

/// `404` unless `member` belongs to the workspace, `403` unless the caller may stop their agents: an
/// owner or admin (or the dev header), an admin never on an owner, and a member whose role lets them
/// stop agents only on a member who holds nothing they lack.
async fn require_manages_member(
    c: &mut sql::PgConnection,
    roles: &Roles,
    org: &OrgBinding,
    member: Uuid,
) -> Result<(), ApiError> {
    org.require(Permission::AgentsStop)?;
    let theirs: Option<String> =
        sql::query_scalar("SELECT role FROM memberships WHERE org_id = $1 AND user_id = $2")
            .bind(org.org_id)
            .bind(member)
            .fetch_optional(&mut *c)
            .await?;
    let theirs = theirs
        .as_deref()
        .and_then(OrgRole::parse)
        .ok_or_else(ApiError::not_found)?;
    // The dev header has no role here and manages it all.
    if org.dev {
        return Ok(());
    }
    let me = org.role.map(|role| Standing {
        role,
        held: org.held,
    });
    let them = Standing {
        role: theirs,
        held: roles.held(c, org.org_id, member).await?,
    };
    if me.is_some_and(|me| may_act_on(&me, &them)) {
        Ok(())
    } else {
        Err(org.refused(above(theirs), ApiError::forbidden()))
    }
}

/// Blocks a person's agents: every agent they connected now, and any they try to connect while the
/// block lasts. Connecting the client again, from this machine or another, cannot get around it:
/// the Connect page refuses to make a new agent for them. Their live sessions are refused within 10
/// seconds; their agents keep their sign-in and work again when the block ends. The person keeps
/// their console access. Only owners and admins block, and an admin never blocks an owner.
/// Blocking again replaces the end of the block; one someone else set takes `holds.manage` to
/// shorten, as it does to lift. Agent identities the person registered are not
/// theirs and are not blocked (block each one on its own).
#[utoipa::path(
    put,
    path = "/v1/orgs/current/members/{user_id}/agent-block",
    operation_id = "block_member_agents",
    tag = "members",
    summary = "Block a person's agents, now and when they reconnect",
    params(("user_id" = String, Path, description = "The member's user public id")),
    request_body = NewAgentBlock,
    responses(
        (status = 200, description = "OK", body = AgentBlock),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn block_member(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(member): ApiPath<String>,
    input: Result<ApiJson<NewAgentBlock>, ApiError>,
) -> Result<Json<AgentBlock>, ApiError> {
    // The body is checked after who may block: a member who may not gets 403, never 400.
    let now = OffsetDateTime::now_utc();
    let roles = state.roles().clone();
    let by_key = org.held.key().is_some();
    let until = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let member = PublicKind::User.resolve(c, &member).await?;
                require_manages_member(c, &roles, &org, member).await?;
                let (at, interval) = block_end(input, now)?;
                let row = sql::query(concat!(
                    "UPDATE memberships m SET agents_blocked_until = CASE WHEN ",
                    kept_block!(
                        "m.agents_blocked_until",
                        "m.agents_blocked_by",
                        "$5",
                        "$6",
                        "$7"
                    ),
                    " THEN GREATEST(m.agents_blocked_until, n.until) ELSE n.until END, \
                     agents_blocked_by = CASE WHEN ",
                    kept_block!(
                        "m.agents_blocked_until",
                        "m.agents_blocked_by",
                        "$5",
                        "$6",
                        "$7"
                    ),
                    " THEN m.agents_blocked_by ELSE $5 END \
                     FROM (SELECT CASE WHEN $3::timestamptz IS NOT NULL THEN $3 \
                       WHEN $4::text IS NOT NULL THEN now() + $4::interval \
                       ELSE 'infinity'::timestamptz END AS until) n \
                     WHERE m.org_id = $1 AND m.user_id = $2 \
                     RETURNING CASE WHEN isfinite(m.agents_blocked_until) \
                       THEN m.agents_blocked_until END AS until",
                ))
                .bind(org.org_id)
                .bind(member)
                .bind(at)
                .bind(interval)
                .bind(org.user)
                .bind(org.has(Permission::HoldsManage))
                .bind(by_key)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let until = row
                    .try_get::<Option<OffsetDateTime>, _>("until")?
                    .map(|t| t.to_offset(time::UtcOffset::UTC));
                let event = audit::member_agents_blocked(org.actor(), org.org_id, member, true);
                audit::append(c, org.org_id, &event).await?;
                Ok::<_, ApiError>(until)
            })
        })
        .await?;
    Ok(Json(AgentBlock {
        blocked: true,
        until,
    }))
}

/// Ends a block on a person's agents now. A person whose agents are not blocked records nothing.
/// A block set on one of their agents on its own stays.
#[utoipa::path(
    delete,
    path = "/v1/orgs/current/members/{user_id}/agent-block",
    operation_id = "unblock_member_agents",
    tag = "members",
    summary = "Unblock a person's agents",
    params(("user_id" = String, Path, description = "The member's user public id")),
    responses(
        (status = 200, description = "OK", body = AgentBlock),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn unblock_member(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(member): ApiPath<String>,
) -> Result<Json<AgentBlock>, ApiError> {
    let roles = state.roles().clone();
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let member = PublicKind::User.resolve(c, &member).await?;
                require_manages_member(c, &roles, &org, member).await?;
                // As for one agent: a block someone else set takes more to lift than to place.
                if !org.has(Permission::HoldsManage) {
                    let block: Option<Option<Uuid>> = sql::query_scalar(
                        "SELECT agents_blocked_by FROM memberships \
                         WHERE org_id = $1 AND user_id = $2 AND agents_blocked_until > now()",
                    )
                    .bind(org.org_id)
                    .bind(member)
                    .fetch_optional(&mut *c)
                    .await?;
                    if block.is_some_and(|by| by.is_none() || by != org.user) {
                        return Err(org.refuse(Permission::HoldsManage));
                    }
                }
                let changed = sql::query(
                    "UPDATE memberships SET agents_blocked_until = NULL, agents_blocked_by = NULL \
                     WHERE org_id = $1 AND user_id = $2 AND agents_blocked_until > now()",
                )
                .bind(org.org_id)
                .bind(member)
                .execute(&mut *c)
                .await?
                .rows_affected();
                if changed > 0 {
                    let event =
                        audit::member_agents_blocked(org.actor(), org.org_id, member, false);
                    audit::append(c, org.org_id, &event).await?;
                }
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(Json(AgentBlock {
        blocked: false,
        until: None,
    }))
}
