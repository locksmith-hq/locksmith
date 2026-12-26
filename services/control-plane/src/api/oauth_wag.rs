//! The Workload Authorization Grant at `/v1/oauth/token` (roadmap
//! docs/design/workload-authorization-grant.md, slice W1; draft-carleton-workload-authz-grant-02,
//! the MCP "Workload Identity Federation" extension).
//!
//! An agent platform signs a short-lived JWT (`typ: oauth-wag+jwt`) saying "this is my agent
//! `sub`"; the agent posts it with `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, the
//! `assertion` and the `resource` (RFC 8707) it wants: the token then works only at that
//! MCP server. No client registration, no stored secret, no refresh token. A workspace trusts a platform with a `wag` workload identity: the platform's
//! issuer and conditions, which are optional unless all the platform's customers share that issuer. It is
//! not an agent and names none: each platform agent is an agent of its own in the workspace, created on its first grant (slice W3). Grants stay the only
//! thing deciding what that agent may do.
//!
//! Order: resource, registrations by the grant's issuer (only stored issuers are ever fetched),
//! signature and the WAG claim rules, the workspace, exactly one matching registration, single-use
//! `jti` (remembered in the database, so on every instance), then the ledger, then the token.
//!
//! A grant names its workspace in one of three ways: its audience is that workspace's own issuer
//! ([`workspace_issuer`]), its `aud_tenant` is the workspace's id, or only one workspace trusts its
//! issuer. A shared issuer needs the first: anyone may register it, so nothing else says which
//! workspace the platform's customer meant.
//! The assertion is held in [`ExternalToken`] and never logged; refusals are OAuth error objects
//! with static descriptions.

use std::collections::HashMap;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use serde_json::{Map, Value};
use time::OffsetDateTime;
use tracing::Instrument;
use url::Url;
use uuid::Uuid;

use super::agents::no_store;
use super::identity_token_uses;
use crate::app::{AgentOAuth, AppState};
use crate::audit;
use crate::auth::external::{self, ExternalToken, TrustAnchor};
use crate::db::sql::{self, Row};
use crate::plans::{self, Counted};
use crate::problem::{ApiError, Kind};
use crate::workload::{self, Condition};
use ls_audit::Actor;

/// RFC 7523 JWT bearer grant type.
pub const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
/// The WAG grant profile (draft section 8), advertised in the metadata.
pub const PROFILE: &str = "urn:ietf:params:oauth:grant-profile:wag";
/// The only scope: what the agent may do comes from its grants.
const SCOPE: &str = "agent";
/// Claims copied to the ledger when present (ids only, never `nickname`).
const RECORDED: [&str; 4] = ["sub", "agent_id", "workspace", "tenant"];
const MAX_RESOURCE: usize = 2048;

/// True when this build can accept grants: a workload verifier and an agent-token signer.
pub fn enabled(state: &AppState) -> bool {
    state.workload_verifier().is_some() && state.agent_signer().is_some()
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
    error_description: &'static str,
}

/// A refusal: an OAuth error code (`invalid_grant`, `invalid_target`, `invalid_request`) and a
/// static description that says who must act.
struct Refusal {
    error: &'static str,
    description: &'static str,
    /// Static label for the span and the ledger.
    reason: &'static str,
}

const fn grant(reason: &'static str, description: &'static str) -> Refusal {
    Refusal {
        error: "invalid_grant",
        description,
        reason,
    }
}

const UNTRUSTED: &str = "the grant is not valid or its issuer is not trusted by a Locksmith workspace; a workspace admin adds the platform under Workload identities";

impl Refusal {
    fn response(&self) -> Response {
        no_store(
            (
                StatusCode::BAD_REQUEST,
                Json(ErrorBody {
                    error: self.error,
                    error_description: self.description,
                }),
            )
                .into_response(),
        )
    }
}

enum Failure {
    Refused(Refusal),
    Api(ApiError),
}

impl From<Refusal> for Failure {
    fn from(r: Refusal) -> Self {
        Self::Refused(r)
    }
}

impl From<sql::Error> for Failure {
    fn from(e: sql::Error) -> Self {
        Self::Api(e.into())
    }
}

impl From<ApiError> for Failure {
    fn from(e: ApiError) -> Self {
        Self::Api(e)
    }
}

#[derive(Serialize)]
struct WagToken {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'static str>,
}

/// The issuer of the agent sign-in as one workspace gives it to an agent platform. A grant made for it signs in to that
/// workspace only, and the platform signs it, so no other workspace can take the grant.
pub(super) fn workspace_issuer(issuer: &str, org_public_id: &str) -> String {
    format!("{issuer}/{org_public_id}")
}

/// The workspace id in an audience made by [`workspace_issuer`].
fn named_workspace<'a>(oauth: &AgentOAuth, audience: &'a str) -> Option<&'a str> {
    audience
        .strip_prefix(oauth.issuer.as_str())?
        .strip_prefix('/')
        .filter(|id| id.starts_with("org_") && id.len() <= 64)
}

/// One `wag` registration of the matched workspace.
struct Registration {
    id: Uuid,
    conditions: Vec<Condition>,
}

/// `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`.
pub async fn token(
    state: &AppState,
    oauth: &AgentOAuth,
    mut f: HashMap<String, SecretString>,
) -> Result<Response, ApiError> {
    let span = tracing::info_span!(
        "wag_grant",
        org_id = tracing::field::Empty,
        policy_id = tracing::field::Empty,
        agent_id = tracing::field::Empty,
        outcome = tracing::field::Empty,
        reason = tracing::field::Empty,
    );
    let requested_scope = f.contains_key("scope");
    let resource = f.remove("resource");
    let assertion = f.remove("assertion").map(ExternalToken::new);
    drop(f);
    let result = run(state, oauth, resource, assertion)
        .instrument(span.clone())
        .await;
    match result {
        Ok(minted) => {
            span.record("outcome", "ok");
            tracing::info!(parent: &span, "workload authorization grant accepted");
            Ok(no_store(
                Json(WagToken {
                    access_token: minted.token,
                    token_type: "Bearer",
                    expires_in: minted.ttl.as_secs(),
                    scope: requested_scope.then_some(SCOPE),
                })
                .into_response(),
            ))
        }
        Err(Failure::Refused(r)) => {
            span.record("outcome", "denied").record("reason", r.reason);
            tracing::info!(parent: &span, reason = r.reason, "workload authorization grant refused");
            Ok(r.response())
        }
        Err(Failure::Api(e)) => Err(e),
    }
}

async fn run(
    state: &AppState,
    oauth: &AgentOAuth,
    resource: Option<SecretString>,
    assertion: Option<ExternalToken>,
) -> Result<crate::agent_token::MintedToken, Failure> {
    let (Some(signer), Some(verifier)) = (state.agent_signer(), state.workload_verifier()) else {
        return Err(ApiError::new(Kind::Unavailable, "workload grants are not configured").into());
    };
    // Without a resource the token is for the whole gateway, like any other agent's.
    let resource = match resource {
        None => None,
        Some(asked) => Some(mcp_path(oauth, asked.expose_secret()).ok_or(Refusal {
            error: "invalid_target",
            description: "resource must be this Locksmith gateway's MCP URL (<gateway>/mcp or a path under it)",
            reason: "resource",
        })?),
    };
    let assertion = assertion.ok_or(Refusal {
        error: "invalid_request",
        description: "assertion is required",
        reason: "no_assertion",
    })?;
    let issuer = external::peek_issuer(&assertion).ok_or(grant("malformed", UNTRUSTED))?;

    // Which workspaces trust this issuer. Only an issuer found here is ever fetched. The workspace an
    // audience names is not to be trusted yet: the signature is checked against that same audience.
    let audience = external::peek_audience(&assertion)
        .filter(|a| named_workspace(oauth, a).is_some())
        .unwrap_or_else(|| oauth.issuer.clone());
    let named = named_workspace(oauth, &audience).map(str::to_owned);
    let candidates = match named {
        Some(public_id) => {
            let org = org_of(state, public_id)
                .await?
                .ok_or(grant("unknown_workspace", UNTRUSTED))?;
            if load(state, org, issuer.clone()).await?.is_empty() {
                return Err(grant("unknown_issuer", UNTRUSTED).into());
            }
            vec![org]
        }
        None if workload::shared_wag_issuer(&issuer) => {
            return Err(grant(
                "shared_issuer",
                "every customer of this agent platform shares its issuer, so the grant's audience must be your workspace's own issuer URL, shown with the platform in Locksmith",
            )
            .into());
        }
        None => registered(state, issuer.clone()).await?,
    };

    let claims = verifier
        .verify_wag(
            &assertion,
            TrustAnchor {
                issuer: &issuer,
                audience: &audience,
            },
        )
        .await
        .map_err(|refused| grant(refused.0, UNTRUSTED))?;
    drop(assertion);
    let claims = claims.0;

    let org_id = workspace(state, &candidates, &claims).await?;
    let span = tracing::Span::current();
    span.record("org_id", tracing::field::display(org_id));

    let registrations = load(state, org_id, issuer.clone()).await?;
    let as_value = Value::Object(claims.clone());
    let mut matching = registrations
        .iter()
        .filter(|r| workload::admits_grant(&issuer, &r.conditions, &as_value));
    let (Some(reg), None) = (matching.next(), matching.next()) else {
        let (reason, description) = if registrations
            .iter()
            .any(|r| workload::admits_grant(&issuer, &r.conditions, &as_value))
        {
            (
                "ambiguous",
                "more than one workload identity in the workspace matches this agent; a workspace admin narrows their conditions",
            )
        } else {
            (
                "claims",
                "no workload identity in the workspace admits this agent; a workspace admin adds or widens one",
            )
        };
        if let Some(r) = registrations.first() {
            denied(state, org_id, r, &issuer, reason, &recorded(&claims)).await;
        }
        return Err(grant(reason, description).into());
    };
    span.record("policy_id", tracing::field::display(reg.id));

    // Counted only for a grant that is let in, so nobody else can use up the platform's sign-ins. The
    // address limit of the token endpoint bounds the rest.
    if !state.workload_abuse().allow_policy(reg.id) {
        return Err(grant(
            "rate_limit_platform",
            "too many grants from this platform; retry later",
        )
        .into());
    }
    let pairs = recorded(&claims);
    if !first_use(state, org_id, &issuer, &claims).await? {
        denied(state, org_id, reg, &issuer, "replay", &pairs).await;
        return Err(grant(
            "replay",
            "this grant was already used; the platform signs a new one",
        )
        .into());
    }
    let agent_id = platform_agent(state, org_id, reg, &issuer, &claims).await?;
    span.record("agent_id", tracing::field::display(agent_id));
    // Past the agent's absolute end no token is minted (agent data model v2).
    // ... and while its `platform` credential is live (agent data model v2).
    let (expired, revoked): (bool, bool) = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                sql::query_as(
                    "SELECT coalesce(a.expires_at <= now(), false), \
                       NOT EXISTS (SELECT 1 FROM agent_credentials cr WHERE cr.agent_id = a.id \
                         AND cr.kind = 'platform' AND cr.revoked_at IS NULL \
                         AND coalesce(cr.expires_at > now(), true)) \
                     FROM agents a WHERE a.id = $1",
                )
                .bind(agent_id)
                .fetch_optional(c)
                .await
            })
        })
        .await?
        .unwrap_or((false, true));
    if expired {
        denied(state, org_id, reg, &issuer, "agent_expired", &pairs).await;
        return Err(grant("agent_expired", "this agent has ended; register a new one").into());
    }
    if revoked {
        denied(state, org_id, reg, &issuer, "credential_revoked", &pairs).await;
        return Err(grant(
            "credential_revoked",
            "this platform agent's sign-in was revoked",
        )
        .into());
    }
    let minted = signer
        .mint_for(agent_id, org_id, resource, OffsetDateTime::now_utc())
        .map_err(|_| ApiError::bare(Kind::Internal))?;
    // The token is only returned once the sign-in is on the ledger (fail closed).
    let event = audit::workload_identity_exchanged(reg.id, agent_id, &issuer, &pairs);
    let policy_id = reg.id;
    let (jti, token_expires_at) = (minted.jti, minted.expires_at);
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                sql::query(
                    "UPDATE workload_identities SET last_used_at = now() WHERE id = $1 \
                     AND (last_used_at IS NULL OR last_used_at < now() - interval '5 minutes')",
                )
                .bind(policy_id)
                .execute(&mut *c)
                .await?;
                // Every platform proof is a connection of its own: a new session on the
                // platform credential.
                let credential: Option<Uuid> = sql::query_scalar(
                    "SELECT id FROM agent_credentials WHERE agent_id = $1 AND kind = 'platform' \
                       AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1",
                )
                .bind(agent_id)
                .fetch_optional(&mut *c)
                .await?;
                super::agent_sessions::open_for_token(
                    &mut *c,
                    org_id,
                    agent_id,
                    credential,
                    false,
                    jti,
                    token_expires_at,
                )
                .await?;
                audit::append(c, org_id, &event).await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(minted)
}

/// The workspaces that trust `issuer`.
async fn registered(state: &AppState, issuer: String) -> Result<Vec<Uuid>, Failure> {
    let rows: Vec<(Uuid, Uuid)> = state
        .db()
        .without_org(move |c| {
            Box::pin(async move {
                sql::query_as("SELECT org_id, id FROM wag_registrations($1)")
                    .bind(issuer)
                    .fetch_all(c)
                    .await
            })
        })
        .await?;
    let mut orgs: Vec<Uuid> = rows.into_iter().map(|(org, _)| org).collect();
    orgs.dedup();
    if orgs.is_empty() {
        return Err(grant("unknown_issuer", UNTRUSTED).into());
    }
    Ok(orgs)
}

/// The workspace with this public id.
async fn org_of(state: &AppState, public_id: String) -> Result<Option<Uuid>, Failure> {
    Ok(state
        .db()
        .without_org(move |c| {
            Box::pin(async move {
                sql::query_scalar("SELECT org_of_public_id($1)")
                    .bind(public_id)
                    .fetch_one(c)
                    .await
            })
        })
        .await?)
}

/// The one of `orgs` the grant signs in to. With `aud_tenant` (the platform's name for the customer's
/// Locksmith account), it must be the public id of one of them. Without it, there may be only one.
async fn workspace(
    state: &AppState,
    orgs: &[Uuid],
    claims: &Map<String, Value>,
) -> Result<Uuid, Failure> {
    match claims.get("aud_tenant") {
        Some(Value::String(tenant)) => match org_of(state, tenant.clone()).await? {
            Some(org) if orgs.contains(&org) => Ok(org),
            _ => Err(grant(
                "aud_tenant",
                "aud_tenant is not a Locksmith workspace that trusts this issuer; set it to the workspace id (org_...) shown with the workload identity",
            )
            .into()),
        },
        Some(_) => Err(grant("aud_tenant", "aud_tenant must be a string").into()),
        None if orgs.len() == 1 => Ok(orgs[0]),
        None => Err(grant(
            "ambiguous_workspace",
            "several Locksmith workspaces trust this issuer; the platform must send aud_tenant set to the workspace id (org_...)",
        )
        .into()),
    }
}

async fn load(
    state: &AppState,
    org_id: Uuid,
    issuer: String,
) -> Result<Vec<Registration>, Failure> {
    let rows = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                sql::query(
                    "SELECT id, conditions::text AS conditions FROM workload_identities \
                     WHERE issuer_kind = 'wag' AND issuer = $1 ORDER BY id LIMIT 64",
                )
                .bind(issuer)
                .fetch_all(c)
                .await
            })
        })
        .await?;
    rows.iter()
        .map(|r| {
            let conditions: Vec<Condition> =
                serde_json::from_str(r.try_get::<&str, _>("conditions")?)
                    .map_err(|e| sql::Error::Decode(e.into()))?;
            Ok(Registration {
                id: r.try_get("id")?,
                conditions,
            })
        })
        .collect::<sql::Result<Vec<_>>>()
        .map_err(Failure::from)
}

/// A claim as display text: a non-empty string of at most `max` characters, control characters
/// and those that hide or reorder others dropped.
fn display_claim(claims: &Map<String, Value>, name: &str, max: usize) -> Option<String> {
    let text: String = claims
        .get(name)?
        .as_str()?
        .chars()
        .filter(|c| !c.is_control() && !ls_mcp_server::upstream::hidden(*c))
        .take(max)
        .collect();
    let text = text.trim().to_owned();
    (!text.is_empty()).then_some(text)
}

/// The agent of the platform agent `(issuer, sub)` (slice W3): every platform agent is an agent of
/// its own in the workspace. Its first grant creates it, named after the grant's `nickname`
/// (display only, never used to decide anything), with a project grant for each entry of the
/// platform's starting access (owner, 2026-12-10); later grants refresh the display ids. A workspace at its plan's agent limit refuses the grant.
async fn platform_agent(
    state: &AppState,
    org_id: Uuid,
    reg: &Registration,
    issuer: &str,
    claims: &Map<String, Value>,
) -> Result<Uuid, Failure> {
    let subject = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 1024)
        .ok_or(grant("subject", UNTRUSTED))?
        .to_owned();
    let platform_agent_id = display_claim(claims, "agent_id", 256);
    let platform_workspace = display_claim(claims, "workspace", 256);
    let nickname = display_claim(claims, "nickname", 64);
    let new_id = Uuid::now_v7();
    let (registration, issuer) = (reg.id, issuer.to_owned());
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                // One creation per platform agent, even when two grants race.
                sql::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                    .bind(format!("platform-agent:{org_id}:{issuer}\n{subject}"))
                    .execute(&mut *c)
                    .await?;
                let known: Option<Uuid> = sql::query_scalar(
                    "SELECT agent_id FROM platform_agents WHERE issuer = $1 AND subject = $2",
                )
                .bind(&issuer)
                .bind(&subject)
                .fetch_optional(&mut *c)
                .await?;
                // Read in this transaction, so the token is refused with the hold it lives under:
                // `agents` refuses every grant; `changes` refuses creating a new agent.
                let holds = crate::holds::active(&mut *c, org_id).await?;
                if let Some(h) = stopped_by(&holds, known.is_none()) {
                    return Err(Failure::Api(crate::holds::refused(h)));
                }
                if let Some(agent_id) = known {
                    sql::query(
                        "UPDATE platform_agents SET platform_agent_id = $3, \
                         platform_workspace = $4, nickname = COALESCE($5, nickname), \
                         last_seen_at = now() \
                         WHERE issuer = $1 AND subject = $2 \
                         AND (last_seen_at < now() - interval '5 minutes' \
                              OR platform_agent_id IS DISTINCT FROM $3 \
                              OR platform_workspace IS DISTINCT FROM $4)",
                    )
                    .bind(&issuer)
                    .bind(&subject)
                    .bind(&platform_agent_id)
                    .bind(&platform_workspace)
                    .bind(&nickname)
                    .execute(&mut *c)
                    .await?;
                    return Ok(agent_id);
                }
                match plans::room(c, org_id, Counted::Agents).await {
                    Ok(()) => {}
                    Err(e) if e.kind == crate::problem::Kind::PlanLimit => {
                        return Err(Failure::Refused(grant(
                            "agent_limit",
                            "the Locksmith workspace has reached its plan's agent limit; an owner removes agents or upgrades",
                        )));
                    }
                    // Anything else (a database error) is an outage, not the owner's to fix.
                    Err(e) => return Err(Failure::Api(e)),
                }
                let base = nickname
                    .clone()
                    .or_else(|| platform_agent_id.clone())
                    .unwrap_or_else(|| "Platform agent".to_owned());
                let name = super::oauth::free_name(c, &base).await?;
                let host = Url::parse(&issuer)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_owned))
                    .unwrap_or_default();
                sql::query(
                    "INSERT INTO agents (id, org_id, name, description, kind) \
                     VALUES ($1, $2, $3, $4, 'platform')",
                )
                .bind(new_id)
                .bind(org_id)
                .bind(&name)
                .bind(format!("Signs in with grants from {host}"))
                .execute(&mut *c)
                .await?;
                let actor = Actor::Service(ls_audit::Code::new("control_plane"));
                audit::append(c, org_id, &audit::agent_created(actor, new_id)).await?;
                // It starts with the access set on the platform it signed in through.
                let scopes: Vec<(Uuid, Uuid, Option<Uuid>)> = sql::query_as(
                    "INSERT INTO agent_grants \
                     (public_id, org_id, agent_id, project_id, environment_id, mode, reason) \
                     SELECT new_public_id('sgr'), org_id, $2, project_id, environment_id, 'relay', $3 \
                     FROM platform_access \
                     WHERE workload_identity_id = $1 ORDER BY created_at, id \
                     ON CONFLICT DO NOTHING \
                     RETURNING id, project_id, environment_id",
                )
                .bind(registration)
                .bind(new_id)
                .bind("Starting access of its agent platform")
                .fetch_all(&mut *c)
                .await?;
                for (grant_id, project_id, environment_id) in scopes {
                    let event = audit::scope_grant_created(
                        actor,
                        grant_id,
                        new_id,
                        project_id,
                        environment_id,
                        None,
                    );
                    audit::append(c, org_id, &event).await?;
                }
                sql::query(
                    "INSERT INTO platform_agents \
                     (org_id, agent_id, workload_identity_id, issuer, subject, \
                      platform_agent_id, platform_workspace, nickname) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                )
                .bind(org_id)
                .bind(new_id)
                .bind(registration)
                .bind(&issuer)
                .bind(&subject)
                .bind(&platform_agent_id)
                .bind(&platform_workspace)
                .bind(&nickname)
                .execute(&mut *c)
                .await?;
                tracing::info!(agent_id = %new_id, "platform agent added");
                Ok::<_, Failure>(new_id)
            })
        })
        .await
}

/// Best effort: a refusal stays a refusal when the ledger write fails.
async fn denied(
    state: &AppState,
    org_id: Uuid,
    reg: &Registration,
    issuer: &str,
    reason: &'static str,
    claims: &[(String, String)],
) {
    // A shared issuer signs for strangers too: their refusals must not become a flood of ledger writes.
    if !state.workload_abuse().allow_refusal(reg.id) {
        return;
    }
    let code = ls_audit::Code::try_new(reason).unwrap_or(ls_audit::Code::new("refused"));
    let event = audit::workload_identity_denied(reg.id, None, issuer, code, claims);
    let result = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                audit::append(c, org_id, &event).await?;
                Ok::<_, ApiError>(())
            })
        })
        .await;
    if let Err(e) = result {
        tracing::warn!(org_id = %org_id, error.type = e.error_type(), error.source = e.source_line(), "workload_identity.denied event could not be recorded");
    }
}

/// `(claim, value)` for the id claims worth keeping, from a verified grant only.
fn recorded(claims: &Map<String, Value>) -> Vec<(String, String)> {
    RECORDED
        .iter()
        .filter_map(|n| {
            claims
                .get(*n)
                .and_then(Value::as_str)
                .map(|v| ((*n).to_owned(), v.to_owned()))
        })
        .collect()
}

/// Remembers the grant in the workspace until it could no longer verify; `false` when it was already used, on this
/// instance or another.
async fn first_use(
    state: &AppState,
    org_id: Uuid,
    issuer: &str,
    claims: &Map<String, Value>,
) -> Result<bool, Failure> {
    let Some((digest, ends)) = identity_token_uses::of(issuer, claims) else {
        return Ok(false);
    };
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move { identity_token_uses::first_use(c, org_id, digest, ends).await })
        })
        .await
        .map_err(Failure::Api)
}

/// The gateway's base URL: `LOCKSMITH_GATEWAY_URL`, or else the issuer's origin when the issuer is
/// served by the gateway (`<gateway>/v1/oauth`).
pub(super) fn gateway_base(oauth: &AgentOAuth) -> Option<Url> {
    let raw = oauth
        .gateway_url
        .clone()
        .or_else(|| oauth.issuer.strip_suffix("/v1/oauth").map(str::to_owned))?;
    Url::parse(raw.trim_end_matches('/')).ok()
}

/// The path of the MCP server `resource` names, from the gateway's base: `/mcp` or a path under it.
/// `None` when it is on another origin or has a query, a fragment or credentials.
fn mcp_path(oauth: &AgentOAuth, resource: &str) -> Option<String> {
    if resource.len() > MAX_RESOURCE {
        return None;
    }
    let (base, asked) = (gateway_base(oauth)?, Url::parse(resource).ok()?);
    if asked.origin() != base.origin()
        || asked.query().is_some()
        || asked.fragment().is_some()
        || !asked.username().is_empty()
        || asked.password().is_some()
    {
        return None;
    }
    let path = asked
        .path()
        .strip_prefix(base.path().trim_end_matches('/'))?
        .trim_end_matches('/');
    let rest = path.strip_prefix("/mcp")?;
    (rest.is_empty() || (rest.starts_with('/') && !rest.split('/').any(|s| s == "..")))
        .then(|| path.to_owned())
}

/// The hold that refuses a workload grant: `agents` stops every agent signing in; `changes`
/// stops a grant that would create a new agent (every other agent-creating route is gated the
/// same way by [`crate::holds::gate`]).
fn stopped_by(holds: &crate::holds::Holds, creates: bool) -> Option<&crate::holds::Hold> {
    holds.stopping(crate::holds::stop::AGENTS).or_else(|| {
        creates
            .then(|| holds.stopping(crate::holds::stop::CHANGES))
            .flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hold(stops: &[&str]) -> crate::holds::Holds {
        crate::holds::Holds(vec![crate::holds::Hold {
            key: "billing.suspension".into(),
            stops: stops.iter().map(|s| (*s).to_owned()).collect(),
            reason: "held".into(),
            placed_at: OffsetDateTime::UNIX_EPOCH,
            placed_by: "service".into(),
        }])
    }

    #[test]
    fn wag_grant_respects_workspace_holds() {
        use crate::holds::{Holds, stop};
        assert!(stopped_by(&Holds::default(), true).is_none());
        assert!(stopped_by(&hold(&[stop::AGENTS]), false).is_some());
        assert!(stopped_by(&hold(&[stop::AGENTS]), true).is_some());
        assert!(stopped_by(&hold(&[stop::CHANGES]), true).is_some());
        // A known agent signing in is access, not a change.
        assert!(stopped_by(&hold(&[stop::CHANGES]), false).is_none());
        assert!(stopped_by(&hold(&[stop::RELAY]), true).is_none());
    }

    fn oauth(issuer: &str, gateway: Option<&str>) -> AgentOAuth {
        let mut o = AgentOAuth::new("https://console.example", Some(issuer));
        o.gateway_url = gateway.map(str::to_owned);
        o
    }

    #[test]
    fn wag_resource_is_the_gateway_mcp_endpoint() {
        let o = oauth("https://gw.example/v1/oauth", None);
        let path = |r: &str| mcp_path(&o, r);
        assert_eq!(path("https://gw.example/mcp").as_deref(), Some("/mcp"));
        assert_eq!(path("https://gw.example/mcp/").as_deref(), Some("/mcp"));
        assert_eq!(
            path("https://gw.example/mcp/upstream/tickets").as_deref(),
            Some("/mcp/upstream/tickets")
        );
        assert_eq!(mcp_path(&o, "https://gw.example/mcpx"), None);
        assert_eq!(mcp_path(&o, "https://gw.example/v1/secrets"), None);
        assert_eq!(mcp_path(&o, "https://evil.example/mcp"), None);
        assert_eq!(mcp_path(&o, "https://gw.example/mcp?x=1"), None);
        assert_eq!(mcp_path(&o, "https://u:p@gw.example/mcp"), None);
        assert_eq!(mcp_path(&o, "http://gw.example/mcp"), None);
        assert_eq!(mcp_path(&o, "not a url"), None);
    }

    #[test]
    fn wag_audience_names_a_workspace_only_under_the_issuer() {
        let o = oauth("https://gw.example/v1/oauth", None);
        let own = workspace_issuer(&o.issuer, "org_1");
        assert_eq!(own, "https://gw.example/v1/oauth/org_1");
        assert_eq!(named_workspace(&o, &own), Some("org_1"));
        for other in [
            "https://gw.example/v1/oauth",
            "https://gw.example/v1/oauth/",
            "https://gw.example/v1/oauthorg_1",
            "https://gw.example/v1/oauth/token",
            "https://evil.example/v1/oauth/org_1",
        ] {
            assert_eq!(named_workspace(&o, other), None, "{other}");
        }
    }

    #[test]
    fn wag_resource_uses_the_gateway_url_when_set() {
        let o = oauth(
            "https://console.example/v1/oauth",
            Some("https://gateway.example/base/"),
        );
        assert_eq!(
            mcp_path(&o, "https://gateway.example/base/mcp").as_deref(),
            Some("/mcp")
        );
        assert_eq!(mcp_path(&o, "https://console.example/mcp"), None);
        // Without a gateway URL, an issuer not ending in /v1/oauth names no gateway.
        let o = oauth("https://as.example/oauth", None);
        assert_eq!(mcp_path(&o, "https://as.example/mcp"), None);
    }

    #[test]
    fn wag_records_only_id_claims() {
        let claims = serde_json::json!({
            "sub": "wimse://idp.example/issuers/iss_a/agent/agent_1",
            "agent_id": "agent_1",
            "workspace": "wrkspc_1",
            "nickname": "Ticket triage",
            "scope": "tickets:read",
        });
        let got = recorded(claims.as_object().unwrap());
        let names: Vec<&str> = got.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["sub", "agent_id", "workspace"]);
    }
}
