//! Live agent sessions as the gateway reports them, and the pause and revoke state it enforces
//! (T8 design decisions 1 to 3). Both routes are `/internal/v1`, reachable only with the gateway
//! service token, and scoped to the org the gateway names.
//!
//! A session is one conversation of an agent, by the agent's own id of it ([`Said::conversation`]): the id its hooks and
//! its recordings say too. It goes on when the agent signs in again, starts again and takes the conversation up, and
//! whatever it uses. Agents say it to the gateway in three ways, and the gateway passes on what it was told:
//!
//! - with the call itself (Codex, in the `_meta` of an MCP call);
//! - with the id of the call, which the agent's hook named a moment before together with the conversation (Claude Code:
//!   [`conversation`]);
//! - in a header of `smith`, which has the id from the agent that runs it.
//!
//! A call of an agent that says none is never guessed to be of a conversation: its token has a session of its own.
//!
//! `POST /internal/v1/agent-sessions` is the gateway's heartbeat: every few seconds it sends the uses it saw since the
//! last one. Each opens its session or moves its `last_seen_at` on, and is noted in `used`. A revoked session is never
//! revived: what still comes in with one of its tokens stays with it, and the gateway refuses the token anyway. With a
//! new token the conversation goes on in a new session. The console reads the rows (`GET /v1/agent-sessions`): a session
//! is live while it is unrevoked and was used in the last 15 minutes, and ended ones stay listed for a day.
//!
//! `GET /internal/v1/agent-access` is what the gateway checks right after verifying an agent
//! token, before any grant lookup or decrypt: whether the org's agents are paused, and which
//! token ids were revoked. The gateway caches it for at most its grant TTL and refuses every
//! agent when it cannot read it (fail closed).
//!
//! Ids, a kind, a slug, times, a call count and the caller's address and `User-Agent` (for the
//! Agents page, shown to admins only): no token, secret or call content.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::ApiJson;
use super::responses::{InternalReadErrors, InternalWriteErrors};
use crate::agent_profile;
use crate::app::AppState;
use crate::auth::ServiceOrgBinding;
use crate::db::sql;
use crate::live::{self, Topic};
use crate::problem::ApiError;

/// Most sessions one report may carry. The gateway sends at most 100 per report, each with a
/// User-Agent cut to 256 characters, so a report stays under the 64 KiB body limit.
pub const MAX_REPORTED: usize = 200;

/// One session the gateway saw since its last report.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReportedSession {
    /// The verified token's `sub`.
    pub agent_id: Uuid,
    /// The verified token's `jti`.
    pub token_jti: Uuid,
    /// The agent's own id of the conversation, when the call said it.
    #[serde(default)]
    #[schema(max_length = 200)]
    pub conversation: Option<String>,
    /// The agent's id of the call, when the call said that alone.
    #[serde(default)]
    #[schema(max_length = 200)]
    pub call_id: Option<String>,
    /// What the session is for: `http`, `git`, `aws`, `pg` or `mcp`.
    #[schema(max_length = 32)]
    pub kind: String,
    /// The binding's name, or `mcp` for the agent MCP endpoint. Never a host or URL.
    #[schema(max_length = 128)]
    pub slug: String,
    /// Calls counted since the last report (0 from a gateway that does not count).
    #[serde(default)]
    pub calls: u32,
    /// The caller's address as the gateway saw it; dropped unless it is an IP address.
    #[serde(default)]
    #[schema(max_length = 64)]
    pub ip: Option<String>,
    /// The caller's `User-Agent`, as sent; stored without control characters, at most 512.
    #[serde(default)]
    #[schema(max_length = 512)]
    pub user_agent: Option<String>,
}

/// A gateway heartbeat.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionReport {
    #[schema(max_items = 200)]
    pub items: Vec<ReportedSession>,
}

/// Most entries of a session's `used` list (`kind:slug`), as the table's check allows.
const MAX_USED: i32 = 16;
/// Most call ids a session keeps: the newest ones, as the table's check allows.
const MAX_CALL_IDS: i32 = 64;
/// How long a session keeps a token, from when it was made: for as long as it can verify, so that a revoke reaches it.
#[allow(clippy::cast_precision_loss)]
const TOKEN_SECONDS: f64 =
    (ls_agent_token::DEFAULT_TTL.as_secs() + ls_agent_token::LEEWAY_SECS + 60) as f64;
/// How long a call may take to come after the hook that named it.
const CALL_SECONDS: f64 = 60.0 * 60.0;

/// What a call of an agent says about the session it belongs to.
#[derive(Debug, Clone, Default)]
pub struct Said {
    /// The verified token's `jti`. Without one there is no session.
    pub token_jti: Option<Uuid>,
    /// The agent's own id of the conversation.
    pub conversation: Option<String>,
    /// The agent's id of the call.
    pub call_id: Option<String>,
}

impl Said {
    pub fn of(
        token_jti: Option<Uuid>,
        conversation: &Option<String>,
        call_id: &Option<String>,
    ) -> Self {
        Self {
            token_jti,
            conversation: conversation.clone(),
            call_id: call_id.clone(),
        }
    }
}

/// An id as agents give them. Anything else is as if it was not said: it must not stop the record of what was done.
fn own_id(s: Option<String>) -> Option<String> {
    let good = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':');
    s.filter(|s| (1..=200).contains(&s.len()) && s.bytes().all(good))
}

/// Lowercase letters, digits, `-`, `_` and `.`, 1 to `max` characters: a kind or a binding slug.
fn label(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
}

#[utoipa::path(
    post,
    path = "/internal/v1/agent-sessions",
    operation_id = "report_agent_sessions",
    tag = "internal",
    summary = "Report the agent sessions the gateway saw (gateway only)",
    description = "Lands each use on the session of its conversation, or on one of its token alone when the call did not say its conversation, opens it when there is none, and moves its `last_seen_at` on. The kind and slug are noted in the session's `used` list (at most 16). A revoked session stays revoked. Also counts `calls` and keeps the last `ip` (only an IP address) and `user_agent` on the session and on the agent's profile. A session of an agent that does not exist in the org is skipped. At most 200 items; a kind or slug that is not a lowercase label is a `400`. Never a token.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agents' org (the tokens' `org`)"),
    ),
    request_body = SessionReport,
    responses(
        (status = 204, description = "Recorded"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn report(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<SessionReport>,
) -> Result<StatusCode, ApiError> {
    if input.items.len() > MAX_REPORTED {
        return Err(ApiError::validation("at most 200 sessions per report"));
    }
    // The error never echoes the value.
    if input
        .items
        .iter()
        .any(|s| !label(&s.kind, 32) || !label(&s.slug, 128))
    {
        return Err(ApiError::validation(
            "`kind` and `slug` must be lowercase labels",
        ));
    }
    let org_id = org.org_id;
    let n = input.items.len();
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                for s in input.items {
                    let calls = i64::from(s.calls);
                    let ip = s.ip.as_deref().and_then(agent_profile::ip);
                    let ua = s
                        .user_agent
                        .as_deref()
                        .and_then(|u| agent_profile::clean(u, agent_profile::USER_AGENT_MAX));
                    // Only for an agent of this org (row-level security scopes the select), so a
                    // deleted agent's session is skipped, not an error.
                    touch(
                        &mut *c,
                        org_id,
                        s.agent_id,
                        Said {
                            token_jti: Some(s.token_jti),
                            conversation: s.conversation,
                            call_id: s.call_id,
                        },
                        Touch {
                            used: Some(format!("{}:{}", s.kind, s.slug)),
                            calls,
                            ip: ip.clone(),
                            user_agent: ua.clone(),
                            ..Touch::default()
                        },
                    )
                    .await?;
                    agent_profile::record_use(
                        &mut *c,
                        org_id,
                        s.agent_id,
                        calls,
                        ip.as_deref(),
                        ua.as_deref(),
                    )
                    .await?;
                }
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    tracing::debug!(sessions = n, "agent sessions reported");
    Ok(StatusCode::NO_CONTENT)
}

/// The session a gateway event belongs to: the kind and slug the gateway notes the use under
/// (`agent_access::SessionReporter::touch`), so the event and the heartbeat land on one row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionUse {
    pub kind: &'static str,
    pub slug: String,
}

impl SessionUse {
    /// A use of one secret (`http`, `git`, `aws`, `pg`): the slug is the secret's id.
    pub fn secret(kind: &'static str, secret_id: Uuid) -> Self {
        Self {
            kind,
            slug: secret_id.hyphenated().to_string(),
        }
    }

    /// The agent MCP endpoint (and the MCP upstream proxy behind it).
    pub fn mcp() -> Self {
        Self {
            kind: "mcp",
            slug: "agent".to_owned(),
        }
    }
}

/// What a heartbeat, a hook or a gateway event does to the session of a call.
#[derive(Default)]
struct Touch {
    /// `kind:slug` to note in `used`.
    used: Option<String>,
    calls: i64,
    ip: Option<String>,
    user_agent: Option<String>,
    /// A call that comes next, by its id.
    next_call: Option<String>,
}

/// The conversation a call is of: as it says, or as the agent's hook said for its id.
async fn conversation_of(
    c: &mut sqlx_postgres::PgConnection,
    org_id: Uuid,
    agent_id: Uuid,
    said: &Said,
) -> sql::Result<Option<String>> {
    if let Some(conversation) = own_id(said.conversation.clone()) {
        return Ok(Some(conversation));
    }
    let Some(call) = own_id(said.call_id.clone()) else {
        return Ok(None);
    };
    sql::query_scalar(
        "SELECT conversation FROM agent_sessions \
         WHERE org_id = $1 AND agent_id = $2 AND call_ids @> ARRAY[$3] \
           AND last_seen_at > now() - make_interval(secs => $4) \
         ORDER BY last_seen_at DESC LIMIT 1",
    )
    .bind(org_id)
    .bind(agent_id)
    .bind(call)
    .bind(CALL_SECONDS)
    .fetch_optional(c)
    .await
    .map(Option::flatten)
}

/// The session of a call, with the use noted and opened when there is none. `None` for a token without an id, and for an
/// agent that is not in the org.
async fn touch(
    c: &mut sqlx_postgres::PgConnection,
    org_id: Uuid,
    agent_id: Uuid,
    said: Said,
    t: Touch,
) -> sql::Result<Option<Uuid>> {
    let Some(jti) = said.token_jti else {
        return Ok(None);
    };
    let conversation = conversation_of(&mut *c, org_id, agent_id, &said).await?;
    if let Some(id) = go_on(&mut *c, org_id, agent_id, jti, conversation.as_deref(), &t).await? {
        return Ok(Some(id));
    }
    let opened: Option<Uuid> = sql::query_scalar(
        "INSERT INTO agent_sessions \
           (org_id, agent_id, conversation, own_token, tokens, calls, ip, user_agent, used, call_ids) \
         SELECT $1, a.id, $4, CASE WHEN $4::text IS NULL THEN $3::uuid END, ARRAY[$3::uuid], $5, $6, $7, \
                array_remove(ARRAY[$8::text], NULL), array_remove(ARRAY[$9::text], NULL) \
         FROM agents a WHERE a.id = $2 \
         ON CONFLICT DO NOTHING RETURNING id",
    )
    .bind(org_id)
    .bind(agent_id)
    .bind(jti)
    .bind(&conversation)
    .bind(t.calls)
    .bind(&t.ip)
    .bind(&t.user_agent)
    .bind(&t.used)
    .bind(&t.next_call)
    .fetch_optional(&mut *c)
    .await?;
    if opened.is_some() {
        live::note(org_id, Topic::Sessions);
        return Ok(opened);
    }
    // Another call opened it in the meantime.
    go_on(c, org_id, agent_id, jti, conversation.as_deref(), &t).await
}

/// Notes the use on the session there is. A token of a revoked session stays with that one.
async fn go_on(
    c: &mut sqlx_postgres::PgConnection,
    org_id: Uuid,
    agent_id: Uuid,
    jti: Uuid,
    conversation: Option<&str>,
    t: &Touch,
) -> sql::Result<Option<Uuid>> {
    sql::query_scalar(
        "UPDATE agent_sessions SET last_seen_at = now(), calls = calls + $5, \
           ip = coalesce($6, ip), user_agent = coalesce($7, user_agent), \
           used = CASE WHEN $8::text IS NULL OR $8 = ANY(used) OR cardinality(used) >= $10 THEN used \
                       ELSE array_append(used, $8) END, \
           tokens = CASE WHEN $3 = ANY(tokens) THEN tokens \
                         ELSE array_append(ARRAY(SELECT j FROM unnest(tokens) AS j \
                           WHERE coalesce(uuid_extract_timestamp(j) > now() - make_interval(secs => $12), true)), $3) END, \
           call_ids = CASE WHEN $9::text IS NULL OR $9 = ANY(call_ids) THEN call_ids \
                           ELSE (array_append(call_ids, $9))[greatest(cardinality(call_ids) + 2 - $11, 1):] END \
         WHERE id = (SELECT id FROM agent_sessions \
                     WHERE org_id = $1 AND agent_id = $2 \
                       AND (conversation = $4 AND (revoked_at IS NULL OR $3 = ANY(tokens)) \
                            OR $4::text IS NULL AND own_token = $3) \
                     ORDER BY $3 = ANY(tokens) DESC, started_at DESC LIMIT 1) \
         RETURNING id",
    )
    .bind(org_id)
    .bind(agent_id)
    .bind(jti)
    .bind(conversation)
    .bind(t.calls)
    .bind(&t.ip)
    .bind(&t.user_agent)
    .bind(&t.used)
    .bind(&t.next_call)
    .bind(MAX_USED)
    .bind(MAX_CALL_IDS)
    .bind(TOKEN_SECONDS)
    .fetch_optional(c)
    .await
}

/// The session a call is of, opened when there is none, and whether it may go on. For a part of the server that ties
/// something of its own to a session. `None` as for [`tag_event`].
pub async fn session_of(
    c: &mut sqlx_postgres::PgConnection,
    org_id: Uuid,
    agent_id: Uuid,
    said: Said,
) -> sql::Result<Option<(Uuid, bool)>> {
    let Some(id) = touch(&mut *c, org_id, agent_id, said, Touch::default()).await? else {
        return Ok(None);
    };
    sql::query_as("SELECT id, revoked_at IS NULL FROM agent_sessions WHERE id = $1")
        .bind(id)
        .fetch_optional(c)
        .await
}

/// Tag `event` with the id of the session of the call it is about, noting `used` on it. The event may be the session's
/// first sign, because the heartbeat only follows every few seconds: then it opens it. With no `used` (a refusal before
/// the call was read) only the revoked session that the token is refused for is named, and none is opened. Nothing is
/// tagged without a token id or for an agent that is not in the org. The ledger gets the session's id only, never the
/// token, its `jti` or the conversation.
pub async fn tag_event(
    c: &mut sqlx_postgres::PgConnection,
    org_id: Uuid,
    agent_id: Uuid,
    said: Said,
    used: Option<SessionUse>,
    event: &mut ls_audit::Event,
) -> sql::Result<()> {
    let id = match used {
        Some(u) => {
            let used = Some(format!("{}:{}", u.kind, u.slug));
            let t = Touch {
                used,
                ..Touch::default()
            };
            touch(c, org_id, agent_id, said, t).await?
        }
        None => {
            sql::query_scalar(
                "SELECT id FROM agent_sessions \
                 WHERE org_id = $1 AND agent_id = $2 AND revoked_at IS NOT NULL AND $3 = ANY(tokens) \
                 ORDER BY revoked_at DESC LIMIT 1",
            )
            .bind(org_id)
            .bind(agent_id)
            .bind(said.token_jti)
            .fetch_optional(c)
            .await?
        }
    };
    if let Some(id) = id {
        event.attrs = std::mem::take(&mut event.attrs).id(ls_audit::attr::SESSION_ID, id);
    }
    Ok(())
}

/// What an agent's hook says right before a call.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NamedCall {
    /// The verified token's `sub`.
    pub agent_id: Uuid,
    /// The verified token's `jti`.
    pub token_jti: Uuid,
    /// The agent's own id of the conversation.
    #[schema(max_length = 200)]
    pub conversation: String,
    /// The agent's id of the call that comes next.
    #[schema(max_length = 200)]
    pub call_id: String,
}

#[utoipa::path(
    post,
    path = "/internal/v1/agent-conversations",
    operation_id = "name_agent_conversation",
    tag = "internal",
    summary = "Say which conversation an agent's next call is of (gateway only)",
    description = "The agent's hook tells the gateway, over the agent's own connection, before the call is made. The call comes with its id alone and is found by it for an hour. Opens the conversation's session when there is none. Nothing for an agent that does not exist in the org. An id with anything but letters, digits and `-_.:` is a `400`.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
    ),
    request_body = NamedCall,
    responses(
        (status = 204, description = "Noted"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn conversation(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<NamedCall>,
) -> Result<StatusCode, ApiError> {
    let (Some(conversation), Some(call)) = (
        own_id(Some(input.conversation)),
        own_id(Some(input.call_id)),
    ) else {
        return Err(ApiError::validation(
            "`conversation` and `call_id` must be ids of at most 200 letters, digits and `-_.:`",
        ));
    };
    let org_id = org.org_id;
    let said = Said {
        token_jti: Some(input.token_jti),
        conversation: Some(conversation),
        call_id: None,
    };
    let t = Touch {
        next_call: Some(call),
        ..Touch::default()
    };
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move { touch(c, org_id, input.agent_id, said, t).await })
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// What the gateway enforces right after token verification.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentAccess {
    /// Every agent of the org is refused while this is set: a live workspace hold stops `agents`.
    pub agents_paused: bool,
    /// The workspace's live holds ([`crate::holds`]): the gateway refuses to relay while one
    /// stops `relay`, and names the hold's reason when it refuses.
    pub holds: Vec<AccessHold>,
    /// Token ids whose sessions were revoked within the last hour; the gateway refuses them.
    pub revoked_jtis: Vec<Uuid>,
    /// When every session was revoked at once, if that was within the last hour: the gateway refuses every token made
    /// before it, also one that no call came with yet and that is therefore in no session.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub revoked_before: Option<OffsetDateTime>,
    /// Agents blocked from the console right now: blocked on their own (`agents.blocked_until`
    /// in the future), connected by a person whose agents are blocked
    /// (`memberships.agents_blocked_until`), or connected by a person who is no longer a member
    /// of the workspace or whose account is suspended. The gateway refuses every token of theirs.
    pub blocked_agents: Vec<Uuid>,
    /// The blocked agents whose person is no longer a member of the workspace (a subset of
    /// `blocked_agents`), so the gateway's refusal says they left rather than that an admin
    /// blocked them.
    pub removed_agents: Vec<Uuid>,
    /// The blocked agents whose person's account is suspended (a subset of `blocked_agents`): no
    /// admin of the workspace can lift that, so the gateway's refusal does not send anyone to one.
    pub suspended_agents: Vec<Uuid>,
}

/// A live workspace hold, as the gateway needs it.
#[derive(Debug, Serialize, ToSchema)]
pub struct AccessHold {
    pub key: String,
    pub stops: Vec<String>,
    pub reason: String,
}

#[utoipa::path(
    get,
    path = "/internal/v1/agent-access",
    operation_id = "get_internal_agent_access",
    tag = "internal",
    summary = "Read the org's agent pause flag, revoked token ids and blocked agents (gateway only)",
    description = "The gateway reads this (cached for at most its grant TTL, failing closed when unreadable) and refuses every agent while `agents_paused` is set, every token whose `jti` is listed or that was made before `revoked_before` and every token of a listed blocked agent, before any grant lookup or decrypt. Ids only.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    responses(
        (status = 200, description = "Pause flag and revoked token ids", body = AgentAccess),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn access(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
) -> Result<Json<AgentAccess>, ApiError> {
    let org_id = org.org_id;
    let access = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let holds = crate::holds::active(&mut *c, org_id).await?;
                let agents_paused = holds.stopping(crate::holds::stop::AGENTS).is_some();
                // A revoked `jti` stays listed for an hour: an agent token lives 15 minutes
                // (`ls_agent_token::DEFAULT_TTL`) plus 30 seconds of leeway, so an hour covers
                // every token that can still verify.
                let revoked_jtis: Vec<Uuid> = sql::query_scalar(
                    "SELECT DISTINCT j FROM agent_sessions, unnest(tokens) AS j \
                     WHERE org_id = $1 AND revoked_at > now() - interval '1 hour' ORDER BY j",
                )
                .bind(org_id)
                .fetch_all(&mut *c)
                .await?;
                let revoked_before: Option<OffsetDateTime> = sql::query_scalar(
                    "SELECT max(at) FROM audit_events \
                     WHERE org_id = $1 AND at > now() - interval '1 hour' \
                       AND kind = 'session.revoked' AND target = 'org:' || $1::text",
                )
                .bind(org_id)
                .fetch_one(&mut *c)
                .await?;
                // Their agents end with a person who is no longer a member.
                let blocked: Vec<(Uuid, bool, bool)> = sql::query_as(concat!(
                    "SELECT a.id, (a.owner_user_id IS NOT NULL AND NOT EXISTS ( \
                       SELECT 1 FROM memberships m \
                       WHERE m.org_id = a.org_id AND m.user_id = a.owner_user_id)) AS removed, \
                       EXISTS (SELECT 1 FROM users su \
                         WHERE su.id = a.owner_user_id AND su.suspended_at IS NOT NULL) AS suspended \
                     FROM agents a WHERE a.org_id = $1 AND ",
                    super::agent_reach::agent_refused!(),
                    " ORDER BY a.id"
                ))
                .bind(org_id)
                .fetch_all(&mut *c)
                .await?;
                // Agents deleted because their person's membership ended are gone from `agents`,
                // but a token minted before stays valid for up to 15 minutes: keep refusing them
                // as removed for the same hour as a revoked `jti`, from their `agent.deleted` event.
                let deleted: Vec<Uuid> = sql::query_scalar(
                    "SELECT DISTINCT substr(target, 7)::uuid FROM audit_events \
                     WHERE org_id = $1 AND at > now() - interval '1 hour' \
                       AND kind = 'agent.deleted' AND target LIKE 'agent:%' \
                       AND attrs ? 'member_id'",
                )
                .bind(org_id)
                .fetch_all(&mut *c)
                .await?;
                let mut removed_agents: Vec<Uuid> = blocked
                    .iter()
                    .filter(|(_, removed, _)| *removed)
                    .map(|(id, ..)| *id)
                    .chain(deleted.iter().copied())
                    .collect();
                removed_agents.sort_unstable();
                removed_agents.dedup();
                let suspended_agents: Vec<Uuid> = blocked
                    .iter()
                    .filter(|(.., suspended)| *suspended)
                    .map(|(id, ..)| *id)
                    .collect();
                let mut blocked_agents: Vec<Uuid> = blocked
                    .into_iter()
                    .map(|(id, ..)| id)
                    .chain(deleted)
                    .collect();
                blocked_agents.sort_unstable();
                blocked_agents.dedup();
                Ok::<_, ApiError>(AgentAccess {
                    agents_paused,
                    holds: holds
                        .0
                        .into_iter()
                        .map(|h| AccessHold {
                            key: h.key,
                            stops: h.stops,
                            reason: h.reason,
                        })
                        .collect(),
                    revoked_jtis,
                    revoked_before: revoked_before.map(|t| t.to_offset(time::UtcOffset::UTC)),
                    blocked_agents,
                    removed_agents,
                    suspended_agents,
                })
            })
        })
        .await?;
    Ok(Json(access))
}

#[cfg(test)]
mod tests {
    use super::{label, own_id};

    #[test]
    fn labels_are_lowercase_and_bounded() {
        for ok in ["http", "pg", "mcp", "stripe-live", "db_main.v2"] {
            assert!(label(ok, 32), "{ok}");
        }
        for bad in ["", "HTTP", "a b", "https://x", "a/b", &"x".repeat(33)] {
            assert!(!label(bad, 32), "{bad:?}");
        }
    }

    #[test]
    fn only_an_id_counts_as_said() {
        for ok in ["790c722e-1d2c", "ses_4fA", "a.b:c", &"x".repeat(200)] {
            assert_eq!(own_id(Some(ok.to_owned())).as_deref(), Some(ok));
        }
        for bad in ["", "a b", "a/b", "é", &"x".repeat(201)] {
            assert_eq!(own_id(Some(bad.to_owned())), None, "{bad:?}");
        }
        assert_eq!(own_id(None), None);
    }
}
