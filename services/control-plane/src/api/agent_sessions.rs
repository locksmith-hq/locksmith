//! Live agent sessions as the gateway reports them, and the pause and revoke state it enforces
//! (T8 design decisions 1 to 3). Both routes are `/internal/v1`, reachable only with the gateway
//! service token, and scoped to the org the gateway names.
//!
//! A session is one connection (agent data model v2, slice V3): the token chain one credential
//! started. The token mint opens it ([`open_for_token`]) and a refresh with the same credential
//! moves it to the new token, so one MCP client connection is one session however often it
//! refreshes and whatever it uses.
//!
//! `POST /internal/v1/agent-sessions` is the gateway's heartbeat: every few seconds it sends the
//! uses it saw since the last one, each keyed by the agent token's `jti`, a kind and a slug. The
//! use lands on the token's session (by its current or previous token id), which has its
//! `last_seen_at` moved on and the kind and slug noted in `used`; a token the mint did not record
//! (minted before slice V3) gets a session of its own. A revoked session is never revived: its row
//! keeps `revoked_at`, and the gateway refuses the token anyway. The console reads the rows
//! (`GET /v1/agent-sessions`): a session is live while it is unrevoked and its newest token may
//! still be valid, and ended sessions stay listed for a day.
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

/// How long after its newest token expired a credential's session can still be continued by a
/// new token: a client that refreshes late (after a 401) keeps its session, one that comes back
/// later starts a new one.
const CHAIN_GRACE_SECONDS: f64 = 15.0 * 60.0;

/// Most entries of a session's `used` list (`kind:slug`), as the table's check allows.
const MAX_USED: i32 = 16;
/// How long past its `exp` a token can still verify: [`ls_agent_token::LEEWAY_SECS`] and as much
/// again for clocks.
const TOKEN_LEEWAY_SECONDS: f64 = 60.0;
const _: () = assert!(ls_agent_token::LEEWAY_SECS <= 30);
/// The most earlier tokens a session keeps (the migration's check). A refresh of a session that
/// holds this many live ones starts a new session.
const MAX_EARLIER_TOKENS: i32 = 32;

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
    description = "Lands each use on the session of its token (found by its current or previous token id; a token with no session gets one) and moves its `last_seen_at` on. The kind and slug are noted in the session's `used` list (at most 16). A revoked session stays revoked. Also counts `calls` and keeps the last `ip` (only an IP address) and `user_agent` on the session and on the agent's profile. A session of an agent that does not exist in the org is skipped. At most 200 items; a kind or slug that is not a lowercase label is a `400`. Never a token.",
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
                    // The token's session, opened here for a token the mint did not record.
                    // Only for an agent of this org (row-level security scopes the select), so a
                    // deleted agent's session is skipped, not an error.
                    touch(
                        &mut *c,
                        org_id,
                        s.agent_id,
                        s.token_jti,
                        Touch {
                            used: Some(format!("{}:{}", s.kind, s.slug)),
                            calls,
                            ip: ip.clone(),
                            user_agent: ua.clone(),
                            open: true,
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

/// What a heartbeat or a gateway event does to the session of a token.
struct Touch {
    /// `kind:slug` to note in `used`.
    used: Option<String>,
    calls: i64,
    ip: Option<String>,
    user_agent: Option<String>,
    /// Open a session for a token that has none (a token minted before slice V3).
    open: bool,
}

/// The session of the agent's token `jti` (its newest token or an earlier one of the chain), with the use noted.
/// `None` when the token has no session and `open` is off, or the agent is not in the org.
async fn touch(
    c: &mut sqlx_postgres::PgConnection,
    org_id: Uuid,
    agent_id: Uuid,
    jti: Uuid,
    t: Touch,
) -> sql::Result<Option<Uuid>> {
    // Noted once, while there is room.
    let found: Option<Uuid> = sql::query_scalar(
        "UPDATE agent_sessions SET last_seen_at = now(), calls = calls + $4, \
           ip = coalesce($5, ip), user_agent = coalesce($6, user_agent), \
           used = CASE WHEN $7::text IS NULL OR $7 = ANY(used) OR cardinality(used) >= $8 THEN used \
                       ELSE array_append(used, $7) END \
         WHERE org_id = $1 AND agent_id = $2 AND (token_jti = $3 OR earlier_jtis @> ARRAY[$3]) \
         RETURNING id",
    )
    .bind(org_id)
    .bind(agent_id)
    .bind(jti)
    .bind(t.calls)
    .bind(&t.ip)
    .bind(&t.user_agent)
    .bind(&t.used)
    .bind(MAX_USED)
    .fetch_optional(&mut *c)
    .await?;
    if found.is_some() || !t.open {
        return Ok(found);
    }
    // A concurrent heartbeat may open it first: then this one lands on that row.
    sql::query_scalar(
        "INSERT INTO agent_sessions \
           (org_id, agent_id, token_jti, calls, ip, user_agent, used, expires_at, acting_user_id) \
         SELECT $1, a.id, $3, $4, $5, $6, coalesce(array_remove(ARRAY[$7::text], NULL), '{}'), \
                now() + interval '15 minutes', a.owner_user_id \
         FROM agents a WHERE a.id = $2 \
         ON CONFLICT (org_id, token_jti) DO UPDATE \
           SET last_seen_at = now(), calls = agent_sessions.calls + excluded.calls \
           WHERE agent_sessions.agent_id = excluded.agent_id \
         RETURNING id",
    )
    .bind(org_id)
    .bind(agent_id)
    .bind(jti)
    .bind(t.calls)
    .bind(&t.ip)
    .bind(&t.user_agent)
    .bind(&t.used)
    .fetch_optional(c)
    .await
}

/// Record the token the mint just issued on its session. With `credential` and `chain`, the
/// credential's newest open session that has not been over for longer than a token's lifetime
/// moves to the new token (a refresh of the same connection; the replaced token stays recognised
/// in `earlier_jtis` while it can still verify, and a session whose list is full is not continued,
/// so no live token drops out of its session); otherwise, and for a new sign-in or a workload or platform
/// proof (every run is its own connection), a new session starts. Returns the session's id, or
/// `None` for an agent that is not in the org.
pub(super) async fn open_for_token(
    c: &mut sqlx_postgres::PgConnection,
    org_id: Uuid,
    agent_id: Uuid,
    credential: Option<Uuid>,
    chain: bool,
    jti: Uuid,
    expires_at: time::OffsetDateTime,
) -> sql::Result<Option<Uuid>> {
    if let (Some(credential), true) = (credential, chain) {
        let continued: Option<Uuid> = sql::query_scalar(
            // Once the newest token is past its expiry and leeway, every earlier one is too (one
            // credential mints them all with one lifetime), so the list starts over.
            "UPDATE agent_sessions SET \
               earlier_jtis = CASE WHEN expires_at < now() - make_interval(secs => $7) THEN '{}'::uuid[] \
                                   ELSE array_append(earlier_jtis, token_jti) END, \
               token_jti = $4, expires_at = $5 \
             WHERE id = ( \
               SELECT id FROM agent_sessions \
               WHERE org_id = $1 AND agent_id = $2 AND credential_id = $3 AND revoked_at IS NULL \
                 AND expires_at > now() - make_interval(secs => $6) \
                 AND (cardinality(earlier_jtis) < $8 OR expires_at < now() - make_interval(secs => $7)) \
               ORDER BY expires_at DESC, id LIMIT 1 FOR UPDATE) \
             RETURNING id",
        )
        .bind(org_id)
        .bind(agent_id)
        .bind(credential)
        .bind(jti)
        .bind(expires_at)
        .bind(CHAIN_GRACE_SECONDS)
        .bind(TOKEN_LEEWAY_SECONDS)
        .bind(MAX_EARLIER_TOKENS)
        .fetch_optional(&mut *c)
        .await?;
        if continued.is_some() {
            return Ok(continued);
        }
    }
    sql::query_scalar(
        "INSERT INTO agent_sessions \
           (org_id, agent_id, token_jti, credential_id, expires_at, acting_user_id) \
         SELECT $1, a.id, $3, $4, $5, a.owner_user_id FROM agents a WHERE a.id = $2 \
         RETURNING id",
    )
    .bind(org_id)
    .bind(agent_id)
    .bind(jti)
    .bind(credential)
    .bind(expires_at)
    .fetch_optional(c)
    .await
}

/// Tag `event` with the id of the session of the agent's token `token_jti`, noting `used` on it and
/// opening a session for a token that has none when this event is its first sign (the heartbeat
/// only follows every few seconds). With no `used` (a refusal before any use is known), the
/// token's session is named if it has one, and none is opened. Nothing is tagged without a `jti`,
/// for an agent that is not in the org, or for a `jti` that belongs to another agent. The ledger
/// gets the session's id only, never the token or its `jti`.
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
    let open = used.is_some();
    let id = touch(
        c,
        org_id,
        agent_id,
        jti,
        Touch {
            used: used.map(|u| format!("{}:{}", u.kind, u.slug)),
            calls: 0,
            ip: None,
            user_agent: None,
            open,
        },
    )
    .await?;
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
                // Every token of a session: its newest and the earlier ones that may still verify.
                let revoked_jtis: Vec<Uuid> = sql::query_scalar(
                    "SELECT DISTINCT j FROM agent_sessions, \
                       unnest(array_prepend(token_jti, earlier_jtis)) AS j \
                     WHERE org_id = $1 AND revoked_at > now() - interval '1 hour' AND j IS NOT NULL \
                     ORDER BY j",
                )
                .bind(org_id)
                .fetch_all(&mut *c)
                .await?;
                // Blocked on their own, past their absolute end (`agents.expires_at`), the agents of
                // a person whose agents are blocked (a reconnected client is a new agent, and the
                // person's block covers it too), and the agents of a person who is no longer a
                // member: their agents end with them.
                let blocked: Vec<(Uuid, bool)> = sql::query_as(
                    "SELECT a.id, (a.owner_user_id IS NOT NULL AND NOT EXISTS ( \
                       SELECT 1 FROM memberships m \
                       WHERE m.org_id = a.org_id AND m.user_id = a.owner_user_id)) AS removed \
                     FROM agents a \
                     WHERE a.org_id = $1 AND (a.blocked_until > now() OR a.expires_at <= now() \
                       OR EXISTS ( \
                       SELECT 1 FROM memberships m \
                       WHERE m.org_id = a.org_id AND m.agents_blocked_until > now() \
                         AND m.user_id = a.owner_user_id) \
                       OR (a.owner_user_id IS NOT NULL AND NOT EXISTS ( \
                         SELECT 1 FROM memberships m \
                         WHERE m.org_id = a.org_id AND m.user_id = a.owner_user_id))) \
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
