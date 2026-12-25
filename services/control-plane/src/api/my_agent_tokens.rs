//! An agent's identity from its user's sign-in (`POST /v1/me/agent-tokens`): the Locksmith app on the user's computer
//! asks for a token for an agent it found there, as the user, with no browser step and nothing to register.
//!
//! The first call for an agent on a computer makes the agent, the user's own and following the user's access, as
//! allowing an MCP client does ([`super::oauth`]). Later calls find it again. The answer is a 15-minute agent token and
//! nothing that renews it: the user's sign-in is the proof each time, so signing out ends the agent too.
//!
//! The program that asks names the agent and the computer. Neither is proof of anything: they only tell the user's own
//! agents apart. What was decided about an agent holds for the same `client` on another computer: while it is blocked no
//! other is made, and a new one starts with the limits an owner or admin set. That does not hold a user who wants
//! around it, who can ask under another `client`, delete the agent and ask again, or allow an MCP client on the Connect
//! page. The block on all of a user's agents (`memberships.agents_blocked_until`) does hold.

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::agents::{self, no_store};
use super::extract::ApiJson;
use super::responses::WriteErrors;
use crate::agent_profile::clean;
use crate::app::AppState;
use crate::audit;
use crate::auth::OrgBinding;
use crate::caller::Caller;
use crate::db::sql::{self, PgConnection};
use crate::holds::{self, stop};
use crate::oauth_clients::sha256_hex;
use crate::plans::{self, Counted};
use crate::problem::{ApiError, Kind};

const MAX_CLIENT: usize = 48;
const MAX_NAME: usize = 64;

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewMyAgentToken {
    /// Which agent it is, such as `claude-code`: lower-case letters, digits and hyphens, at most 48.
    pub client: String,
    /// What to call it, such as `Claude Code`: at most 64 characters. Used when the agent is made.
    pub name: String,
    /// A random id the app made for this computer: 16 to 64 letters, digits, hyphens and underscores. Kept only as a hash.
    pub device: String,
}

#[derive(Serialize, ToSchema)]
pub struct MyAgentToken {
    /// A 15-minute agent token (ML-DSA-44 + Ed25519 JWT, audience `gateway`).
    pub access_token: String,
    /// Seconds until it expires (900).
    pub expires_in: u64,
    /// Public id of the agent.
    pub agent_id: Uuid,
    /// The agent's name in the workspace.
    pub agent_name: String,
    /// Where the agent uses the token. Absent when this install names no gateway.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_url: Option<String>,
}

/// The agent as `agent_profiles.oauth_software_id` names it. An MCP client can register any software id, but its profile
/// always has a redirect URI, and one made here never does.
fn software_id(input: &NewMyAgentToken) -> String {
    format!("{}@{}", input.client, &sha256_hex(&input.device)[..16])
}

fn check(input: &NewMyAgentToken) -> Result<String, ApiError> {
    let word = |s: &str, b: fn(u8) -> bool| s.bytes().all(b);
    let client = &input.client;
    if !(1..=MAX_CLIENT).contains(&client.len())
        || !word(client, |b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
        })
    {
        return Err(ApiError::validation(
            "`client` must be 1 to 48 lower-case letters, digits and hyphens",
        ));
    }
    if !(16..=64).contains(&input.device.len())
        || !word(&input.device, |b| {
            b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
        })
    {
        return Err(ApiError::validation(
            "`device` must be 16 to 64 letters, digits, hyphens and underscores",
        ));
    }
    clean(&input.name, MAX_NAME).ok_or_else(|| ApiError::validation("`name` must not be empty"))
}

/// Get a token for one of the user's own agents, making the agent the first time.
#[utoipa::path(
    post,
    path = "/v1/me/agent-tokens",
    operation_id = "create_my_agent_token",
    tag = "agents",
    summary = "Get a token for an agent on the user's computer, from the user's own sign-in",
    description = "For the Locksmith app. The first call for an agent on a computer makes the agent: it belongs to the user and can use what the user may use. Later calls answer a token for the same agent. There is no refresh token: the app asks again with the user's sign-in.",
    request_body = NewMyAgentToken,
    responses(
        (status = 200, description = "The token", body = MyAgentToken,
            headers(("Cache-Control" = String, description = "`no-store`"))),
        WriteErrors,
    ),
    security(("bearer" = []))
)]
pub async fn create(
    State(state): State<AppState>,
    org: OrgBinding,
    from: Caller,
    ApiJson(input): ApiJson<NewMyAgentToken>,
) -> Result<Response, ApiError> {
    // The development caller names no user, so there is nobody for the agent to belong to.
    let me = org.user.ok_or_else(ApiError::unauthenticated)?;
    let name = check(&input)?;
    if state.agent_signer().is_none() {
        return Err(ApiError::new(
            Kind::Unavailable,
            "agent token signing is not configured",
        ));
    }
    let org_id = org.org_id;
    let signer = state.clone();
    let (minted, agent_id, agent_name) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                // Two calls for a new agent at once make one.
                sql::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                    .bind(format!("my-agent:{org_id}:{me}:{}", input.client))
                    .execute(&mut *c)
                    .await?;
                let live = holds::active(&mut *c, org_id).await?;
                if live.stopping(stop::AGENTS).is_some() {
                    return Err(agents::held_error());
                }
                if let Some(until) = crate::agent_rights::person_agents_blocked(c, me).await? {
                    return Err(super::oauth::agents_blocked(until));
                }
                let software = software_id(&input);
                let known: Option<(Uuid, String, bool)> = sql::query_as(
                    "SELECT a.id, a.name, coalesce(a.expires_at <= now(), false) \
                     FROM agents a JOIN agent_profiles p ON p.agent_id = a.id \
                     WHERE a.owner_user_id = $1 AND p.oauth_software_id = $2 AND p.oauth_redirect_uri IS NULL \
                     ORDER BY a.created_at, a.id LIMIT 1",
                )
                .bind(me)
                .bind(&software)
                .fetch_optional(&mut *c)
                .await?;
                let (agent_id, name) = match known {
                    Some((_, _, true)) => {
                        return Err(ApiError::new(
                            Kind::Forbidden,
                            "This agent reached the end date set for it.",
                        ));
                    }
                    Some((id, name, false)) => (id, name),
                    None => {
                        if let Some(h) = live.stopping(stop::CHANGES) {
                            return Err(holds::refused(h));
                        }
                        let made = Made {
                            name,
                            client: input.client,
                            software,
                            from,
                        };
                        make(c, org, me, made).await?
                    }
                };
                let credential = credential(c, org, agent_id).await?;
                let minted = signer
                    .agent_signer()
                    .and_then(|s| s.mint(agent_id, org_id, OffsetDateTime::now_utc()).ok())
                    .ok_or_else(|| ApiError::bare(Kind::Unavailable))?;
                super::agent_sessions::open_for_token(
                    c,
                    org_id,
                    agent_id,
                    credential,
                    true,
                    minted.jti,
                    minted.expires_at,
                )
                .await?;
                Ok::<_, ApiError>((minted, agent_id, name))
            })
        })
        .await?;
    tracing::info!(agent_id = %agent_id, "agent signed in with its user's sign-in");
    let gateway_url = state
        .agent_oauth()
        .and_then(super::oauth_wag::gateway_base)
        .map(|u| u.as_str().trim_end_matches('/').to_owned());
    Ok(no_store(
        Json(MyAgentToken {
            access_token: minted.token,
            expires_in: minted.ttl.as_secs(),
            agent_id,
            agent_name,
            gateway_url,
        })
        .into_response(),
    ))
}

/// An agent to make.
struct Made {
    name: String,
    client: String,
    software: String,
    from: Caller,
}

/// Make the user's agent, following the user's access.
async fn make(
    c: &mut PgConnection,
    org: OrgBinding,
    me: Uuid,
    made: Made,
) -> Result<(Uuid, String), ApiError> {
    let org_id = org.org_id;
    // The same agent of this user under another computer's id.
    let blocked: bool = sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agents a JOIN agent_profiles p ON p.agent_id = a.id \
         WHERE a.owner_user_id = $1 AND a.blocked_until > now() AND p.oauth_redirect_uri IS NULL \
           AND split_part(p.oauth_software_id, '@', 1) = $2)",
    )
    .bind(me)
    .bind(&made.client)
    .fetch_one(&mut *c)
    .await?;
    if blocked {
        return Err(ApiError::new(
            Kind::Forbidden,
            "This agent is blocked in this workspace. It works again when the block ends.",
        ));
    }
    plans::room(c, org_id, Counted::Agents).await?;
    let agent_id = Uuid::now_v7();
    let name = super::oauth::free_name(c, &made.name).await?;
    sql::query(
        "INSERT INTO agents (id, org_id, name, description, kind, owner_user_id, limits, limits_by_admin) \
         SELECT $1, $2, $3, $4, 'user', $5, l.limits, l.limits IS NOT NULL \
         FROM (SELECT 1) one LEFT JOIN LATERAL ( \
           SELECT a.limits FROM agents a JOIN agent_profiles p ON p.agent_id = a.id \
           WHERE a.owner_user_id = $5 AND a.limits_by_admin AND a.limits IS NOT NULL \
             AND p.oauth_redirect_uri IS NULL AND split_part(p.oauth_software_id, '@', 1) = $6 \
           ORDER BY a.updated_at DESC, a.id LIMIT 1) l ON true",
    )
    .bind(agent_id)
    .bind(org_id)
    .bind(&name)
    .bind("Found on the user's computer by the Locksmith app")
    .bind(me)
    .bind(&made.client)
    .execute(&mut *c)
    .await?;
    sql::query(
        "INSERT INTO agent_profiles \
         (org_id, agent_id, connected_by, connected_at, connect_ip, connect_user_agent, connect_location, \
          oauth_client_name, oauth_software_id, follows_person) \
         VALUES ($1, $2, $3, now(), $4, $5, $6, $7, $8, true)",
    )
    .bind(org_id)
    .bind(agent_id)
    .bind(me)
    .bind(made.from.ip)
    .bind(made.from.user_agent)
    .bind(made.from.location)
    .bind(&made.name)
    .bind(made.software)
    .execute(&mut *c)
    .await?;
    audit::append(c, org_id, &audit::agent_created(org.actor(), agent_id)).await?;
    Ok((agent_id, name))
}

/// The credential the agent's sessions hang on, so that a renewed token continues its session. It is a sign-in like any
/// user's agent has, whose secret nobody was given: only the user's sign-in gets a token.
async fn credential(
    c: &mut PgConnection,
    org: OrgBinding,
    agent_id: Uuid,
) -> Result<Option<Uuid>, ApiError> {
    let live: Option<Uuid> = sql::query_scalar(
        "UPDATE agent_credentials SET last_used_at = now() \
         WHERE agent_id = $1 AND kind = 'oauth' AND revoked_at IS NULL RETURNING id",
    )
    .bind(agent_id)
    .fetch_optional(&mut *c)
    .await?;
    if live.is_some() {
        return Ok(live);
    }
    let (_, hash) = agents::new_enrollment(org.org_id, agent_id).await?;
    Ok(agents::new_secret(c, agent_id, &hash, None).await?)
}
