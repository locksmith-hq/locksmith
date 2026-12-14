//! Live agent sessions as the gateway reports them, and the pause and revoke state it enforces
//! (T8 design decisions 1 to 3). Both routes are `/internal/v1`, reachable only with the gateway
//! service token, and scoped to the org the gateway names.
//!
//! `POST /internal/v1/agent-sessions` is the gateway's heartbeat: every few seconds it sends the
//! sessions it saw since the last one, each keyed by the agent token's `jti`, a kind and a slug.
//! A session seen for the first time is opened; a known one has its `last_seen_at` moved on. A
//! revoked session is never revived: its row keeps `revoked_at`, and the gateway refuses the
//! token anyway. The console reads the rows (NestJS `GET /v1/agent-sessions`): a session is live
//! while it is unrevoked and its 15-minute token may still be valid, and ended sessions stay
//! listed for a day.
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
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::ApiJson;
use super::responses::{InternalReadErrors, InternalWriteErrors};
use crate::agent_profile;
use crate::app::AppState;
use crate::auth::ServiceOrgBinding;
use crate::db::sql;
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
    description = "Opens a session the first time a (`token_jti`, `kind`, `slug`) is reported and moves its `last_seen_at` on afterwards. A revoked session stays revoked. Also counts `calls` and keeps the last `ip` (only an IP address) and `user_agent` on the session and on the agent's profile. A session of an agent that does not exist in the org is skipped. At most 200 items; a kind or slug that is not a lowercase label is a `400`. Never a token.",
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
                    // Opened the first time, moved on afterwards (one row per token, kind and
                    // slug, 0046). Inserted only for an agent of this org (row-level security
                    // scopes the select), so a deleted agent's session is skipped, not an error.
                    sql::query(
                        "INSERT INTO agent_sessions \
                           (org_id, agent_id, token_jti, kind, slug, calls, ip, user_agent) \
                         SELECT $1, a.id, $3, $4, $5, $6, $7, $8 FROM agents a WHERE a.id = $2 \
                         ON CONFLICT (org_id, token_jti, kind, slug) DO UPDATE \
                           SET last_seen_at = now(), calls = agent_sessions.calls + excluded.calls, \
                               ip = coalesce(excluded.ip, agent_sessions.ip), \
                               user_agent = coalesce(excluded.user_agent, agent_sessions.user_agent)",
                    )
                    .bind(org_id)
                    .bind(s.agent_id)
                    .bind(s.token_jti)
                    .bind(&s.kind)
                    .bind(&s.slug)
                    .bind(calls)
                    .bind(&ip)
                    .bind(&ua)
                    .execute(&mut *c)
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

/// Tag `event` with the id of the session the agent's token `token_jti` opened for `used`, opening
/// that session when this event is its first sign (the heartbeat only follows every few seconds).
/// With no `used` (a refusal before any use is known), the token's most recently seen session is
/// named, and none is opened. Nothing is tagged without a `jti`, for an agent that is not in the
/// org, or for a `jti` that belongs to another agent. The ledger gets the session's id only, never
/// the token or its `jti`.
pub async fn tag_event(
    c: &mut sqlx_postgres::PgConnection,
    org_id: Uuid,
    agent_id: Uuid,
    token_jti: Option<Uuid>,
    used: Option<SessionUse>,
    event: &mut ls_audit::Event,
) -> sql::Result<()> {
    let Some(jti) = token_jti else {
        return Ok(());
    };
    let id: Option<Uuid> = match used {
        Some(u) => {
            sql::query_scalar(
                "INSERT INTO agent_sessions (org_id, agent_id, token_jti, kind, slug) \
                 SELECT $1, a.id, $3, $4, $5 FROM agents a WHERE a.id = $2 \
                 ON CONFLICT (org_id, token_jti, kind, slug) DO UPDATE \
                   SET last_seen_at = agent_sessions.last_seen_at \
                   WHERE agent_sessions.agent_id = excluded.agent_id \
                 RETURNING id",
            )
            .bind(org_id)
            .bind(agent_id)
            .bind(jti)
            .bind(u.kind)
            .bind(u.slug)
            .fetch_optional(c)
            .await?
        }
        None => {
            sql::query_scalar(
                "SELECT id FROM agent_sessions \
                 WHERE org_id = $1 AND agent_id = $2 AND token_jti = $3 \
                 ORDER BY last_seen_at DESC, id LIMIT 1",
            )
            .bind(org_id)
            .bind(agent_id)
            .bind(jti)
            .fetch_optional(c)
            .await?
        }
    };
    if let Some(id) = id {
        event.attrs = std::mem::take(&mut event.attrs).id(ls_audit::attr::SESSION_ID, id);
    }
    Ok(())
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
    /// Agents blocked from the console right now: blocked on their own (`agents.blocked_until`
    /// in the future), connected by a person whose agents are blocked
    /// (`memberships.agents_blocked_until`), or connected by a person who is no longer a member
    /// of the workspace. The gateway refuses every token of theirs.
    pub blocked_agents: Vec<Uuid>,
    /// The blocked agents whose person is no longer a member of the workspace (a subset of
    /// `blocked_agents`), so the gateway's refusal says they left rather than that an admin
    /// blocked them.
    pub removed_agents: Vec<Uuid>,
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
    description = "The gateway reads this (cached for at most its grant TTL, failing closed when unreadable) and refuses every agent while `agents_paused` is set, every token whose `jti` is listed and every token of a listed blocked agent, before any grant lookup or decrypt. Ids only.",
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
                    "SELECT DISTINCT token_jti FROM agent_sessions \
                     WHERE org_id = $1 AND revoked_at > now() - interval '1 hour' \
                     ORDER BY token_jti",
                )
                .bind(org_id)
                .fetch_all(&mut *c)
                .await?;
                // Blocked on their own, the agents of a person whose agents are blocked (a
                // reconnected client is a new agent, and the person's block covers it too), and
                // the agents of a person who is no longer a member: their agents end with them.
                let blocked: Vec<(Uuid, bool)> = sql::query_as(
                    "SELECT a.id, (w.person IS NOT NULL AND NOT EXISTS ( \
                       SELECT 1 FROM memberships m \
                       WHERE m.org_id = a.org_id AND m.user_id = w.person)) AS removed \
                     FROM agents a \
                     LEFT JOIN agent_profiles p ON p.org_id = a.org_id AND p.agent_id = a.id \
                     CROSS JOIN LATERAL (SELECT coalesce(p.connected_by, \
                       (SELECT o.created_by FROM agent_oauth_codes o \
                        WHERE o.agent_id = a.id ORDER BY o.created_at LIMIT 1)) AS person) w \
                     WHERE a.org_id = $1 AND (a.blocked_until > now() OR EXISTS ( \
                       SELECT 1 FROM memberships m \
                       WHERE m.org_id = a.org_id AND m.agents_blocked_until > now() \
                         AND m.user_id = w.person) \
                       OR (w.person IS NOT NULL AND NOT EXISTS ( \
                         SELECT 1 FROM memberships m \
                         WHERE m.org_id = a.org_id AND m.user_id = w.person))) \
                     ORDER BY a.id",
                )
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
                    .filter(|(_, removed)| *removed)
                    .map(|(id, _)| *id)
                    .chain(deleted.iter().copied())
                    .collect();
                removed_agents.sort_unstable();
                removed_agents.dedup();
                let mut blocked_agents: Vec<Uuid> = blocked
                    .into_iter()
                    .map(|(id, _)| id)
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
                    blocked_agents,
                    removed_agents,
                })
            })
        })
        .await?;
    Ok(Json(access))
}

#[cfg(test)]
mod tests {
    use super::label;

    #[test]
    fn labels_are_lowercase_and_bounded() {
        for ok in ["http", "pg", "mcp", "stripe-live", "db_main.v2"] {
            assert!(label(ok, 32), "{ok}");
        }
        for bad in ["", "HTTP", "a b", "https://x", "a/b", &"x".repeat(33)] {
            assert!(!label(bad, 32), "{bad:?}");
        }
    }
}
