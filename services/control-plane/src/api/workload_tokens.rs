//! `POST /v1/workload-tokens`: exchange an external OIDC token for an agent token (D4 design
//! decisions 1, 2, 7 and 8).
//!
//! The body names a trust policy by its non-secret `lsw_` handle and carries the external JWT.
//! The handle opens the org under row-level security and selects one policy; the JWT is verified
//! against that policy's stored issuer and audience, its claims must satisfy every condition,
//! and only then is an ordinary agent token minted for the policy's agent (the same
//! `AgentTokenSigner::mint` as `POST /v1/agent-tokens`). Grants stay the only thing deciding what
//! the token can do at the gateway.
//!
//! Every failure after the body parses is the same `401`. The reason is a static label on the
//! `exchange_workload_token` span and, once the policy is known, in a `workload_identity.denied`
//! ledger event. The external token never reaches a span, a log line, an error or the ledger: it
//! is held in [`ExternalToken`] (no `Debug`, `Display`, `Clone` or `Serialize`).

use axum::Json;
use axum::extract::{ConnectInfo, FromRequestParts, State};
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;
use tracing::Instrument;
use utoipa::ToSchema;
use uuid::Uuid;

use super::agents::{AgentToken, no_store};
use super::extract::SecretJson;
use super::responses::TokenErrors;
use crate::agent_token::MintedToken;
use crate::app::AppState;
use crate::audit;
use crate::auth::external::ExternalToken;
use crate::db::sql::{self, Row};
use crate::problem::{ApiError, Kind};
use crate::workload::{self, Condition, IssuerKind};

/// A `last_used_at` write is skipped when the stored value is newer than this many seconds.
const LAST_USED_THROTTLE_SECS: i64 = 300;

/// The address a sign-in is counted for ([`crate::caller::address`]): the caller's, also behind a reverse proxy, where the
/// connection's own address is the same for everyone and one caller could use up the attempts of all. The connection's
/// when the proxy names nobody. In-process test requests have none, and then no per-source limit applies.
pub struct Peer(pub(crate) Option<IpAddr>);

impl Peer {
    pub fn address(&self) -> Option<IpAddr> {
        self.0
    }
}

impl FromRequestParts<AppState> for Peer {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let named = crate::caller::address(state, &parts.extensions, &parts.headers);
        Ok(Self(named.or_else(|| {
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(a)| a.ip().to_canonical())
        })))
    }
}

/// Request body of a workload token exchange. No `Debug`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkloadTokenRequest {
    /// The policy handle (`lsw_...`) from the workload identity. Not a secret.
    pub policy: String,
    /// The external OIDC token (GitHub Actions or Kubernetes). Used once, never stored or logged.
    #[schema(value_type = String, format = Password, write_only)]
    pub token: ExternalToken,
}

#[utoipa::path(
    post,
    path = "/v1/workload-tokens",
    operation_id = "create_workload_token",
    tag = "workload-identities",
    summary = "Exchange an external workload token for an agent token",
    description = "Verifies the external OIDC token against the policy's stored issuer and audience, checks the policy's claim conditions, and returns the same 15-minute agent token as `POST /v1/agent-tokens` for the policy's agent. An unknown policy, an invalid or mismatching token and an unreachable issuer are all the same `401`.",
    request_body = WorkloadTokenRequest,
    responses(
        (status = 200, description = "A token", body = AgentToken,
            headers(("Cache-Control" = String, description = "`no-store`"))),
        TokenErrors,
    ),
)]
pub async fn exchange(
    State(state): State<AppState>,
    Peer(peer): Peer,
    SecretJson(input): SecretJson<WorkloadTokenRequest>,
) -> Result<Response, ApiError> {
    let span = tracing::info_span!(
        "exchange_workload_token",
        policy_id = tracing::field::Empty,
        agent_id = tracing::field::Empty,
        org_id = tracing::field::Empty,
        outcome = tracing::field::Empty,
        reason = tracing::field::Empty,
    );
    let minted = run(&state, peer, input)
        .instrument(span.clone())
        .await
        .inspect_err(|d| {
            span.record("outcome", "denied")
                .record("reason", d.reason());
            tracing::info!(parent: &span, reason = d.reason(), "workload token exchange refused");
        })
        .map_err(Denial::into_error)?;
    span.record("outcome", "ok");
    tracing::info!(parent: &span, "workload token exchanged");
    Ok(no_store(
        Json(AgentToken {
            access_token: minted.token,
            token_type: "Bearer",
            expires_in: minted.ttl.as_secs(),
            expires_at: minted.expires_at,
        })
        .into_response(),
    ))
}

/// Why an exchange failed. Recorded on the span, never returned: every credential failure is
/// the same `401`.
enum Denial {
    NotConfigured,
    /// The handle did not parse.
    Malformed,
    /// No such policy in that org.
    UnknownPolicy,
    /// The verifier refused the external token (its static label).
    Token(&'static str),
    /// The token verified but the policy's conditions did not hold.
    Claims,
    /// A rate limit was exceeded (`rate_limit_source` or `rate_limit_policy`).
    RateLimited(&'static str),
    /// The token's `jti` was already used.
    Replay,
    /// A workspace hold stops agents ([`crate::holds`]).
    Held,
    /// The mapped agent passed its absolute end (`agents.expires_at`).
    AgentExpired,
    Database(Kind),
    Internal,
}

impl Denial {
    fn reason(&self) -> &'static str {
        match self {
            Self::NotConfigured => "not_configured",
            Self::Malformed => "malformed",
            Self::UnknownPolicy => "unknown_policy",
            Self::Token(label) => label,
            Self::Claims => "claims",
            Self::RateLimited(label) => label,
            Self::Replay => "replay",
            Self::Held => "workspace_held",
            Self::AgentExpired => "agent_expired",
            Self::Database(_) => "database_error",
            Self::Internal => "internal_error",
        }
    }

    fn into_error(self) -> ApiError {
        match self {
            Self::NotConfigured => ApiError::new(
                Kind::Unavailable,
                "workload token exchange is not configured",
            ),
            Self::Malformed
            | Self::UnknownPolicy
            | Self::Token(_)
            | Self::Claims
            | Self::RateLimited(_)
            | Self::Replay
            | Self::AgentExpired => ApiError::unauthenticated(),
            Self::Held => super::agents::held_error(),
            Self::Database(kind) => ApiError::bare(kind),
            Self::Internal => ApiError::bare(Kind::Internal),
        }
    }
}

/// The stored policy fields the exchange needs.
struct Policy {
    kind: IssuerKind,
    issuer: String,
    audience: String,
    agent_id: Uuid,
    conditions: Vec<Condition>,
    /// The mapped agent passed its absolute end; refused only once the token verified.
    agent_expired: bool,
}

fn db_denial(e: sql::Error) -> Denial {
    Denial::Database(ApiError::from(e).kind)
}

async fn run(
    state: &AppState,
    source: Option<IpAddr>,
    input: WorkloadTokenRequest,
) -> Result<MintedToken, Denial> {
    let (Some(signer), Some(verifier)) = (state.agent_signer(), state.workload_verifier()) else {
        return Err(Denial::NotConfigured);
    };
    let abuse = state.workload_abuse();
    // The caller's own limit runs before any database or issuer work. A refusal by a limit is not
    // written to the ledger: a flood must not turn into ledger writes. The span carries it.
    if source.is_some_and(|ip| !abuse.allow_source(ip)) {
        return Err(Denial::RateLimited("rate_limit_source"));
    }
    let (org_id, policy_id) = workload::parse_handle(&input.policy).ok_or(Denial::Malformed)?;
    let span = tracing::Span::current();
    span.record("policy_id", tracing::field::display(policy_id));
    span.record("org_id", tracing::field::display(org_id));

    let policy = load_policy(state, org_id, policy_id).await?;
    let holds = state
        .hold_gate()
        .holds(state, org_id)
        .await
        .map_err(|e| Denial::Database(e.kind))?;
    if holds.stopping(crate::holds::stop::AGENTS).is_some() {
        return Err(Denial::Held);
    }
    span.record("agent_id", tracing::field::display(policy.agent_id));

    let verified = verifier
        .verify_external(
            &input.token,
            crate::auth::external::TrustAnchor {
                issuer: &policy.issuer,
                audience: &policy.audience,
            },
        )
        .await;
    drop(input);
    // The values of the claims the policy names, from the verified token only; empty when the
    // token did not verify (nothing from an unverified token is recorded).
    let mut recorded: Vec<(String, String)> = Vec::new();
    let outcome = match verified {
        Err(refused) => Err(Denial::Token(refused.0)),
        Ok(claims)
            if workload::admits(
                policy.kind,
                &policy.issuer,
                &policy.conditions,
                &claims.as_value(),
            ) =>
        {
            // Counted once the token is checked, and refusals apart: the policy's handle is no
            // secret, so whoever knows it could otherwise keep the real jobs out.
            if !abuse.allow_policy(policy_id) {
                return Err(Denial::RateLimited("rate_limit_policy"));
            }
            recorded = named_claim_pairs(&policy.conditions, &claims.0);
            // Only the claims the policy names are ever recorded.
            tracing::info!(
                parent: &span,
                claims = %named_claims(&recorded),
                "external token matched the policy"
            );
            if is_replay(abuse, &policy.issuer, &claims.0) {
                Err(Denial::Replay)
            } else if policy.agent_expired {
                Err(Denial::AgentExpired)
            } else {
                signer
                    .mint(policy.agent_id, org_id, OffsetDateTime::now_utc())
                    .map_err(|_| Denial::Internal)
            }
        }
        Ok(claims) => {
            recorded = named_claim_pairs(&policy.conditions, &claims.0);
            Err(Denial::Claims)
        }
    };
    match outcome {
        Ok(minted) => {
            // The token is only returned once the exchange is on the ledger (fail closed).
            record_exchanged(state, org_id, policy_id, &policy, &recorded, &minted).await?;
            Ok(minted)
        }
        Err(denial) => {
            if abuse.allow_refusal(policy_id) {
                record_denied(
                    state,
                    org_id,
                    policy_id,
                    &policy,
                    denial.reason(),
                    &recorded,
                )
                .await;
            }
            Err(denial)
        }
    }
}

async fn load_policy(state: &AppState, org_id: Uuid, policy_id: Uuid) -> Result<Policy, Denial> {
    let row = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                sql::query(
                    // The trust from the policy, the mapping from its live `workload` credential (agent data
                    // model v2): no live credential, no exchange.
                    "SELECT w.issuer_kind, w.issuer, w.audience, cr.agent_id, cr.conditions::text AS conditions, \
                       coalesce((SELECT a.expires_at <= now() FROM agents a WHERE a.id = cr.agent_id), false) \
                         OR coalesce(cr.expires_at <= now(), false) AS agent_expired \
                     FROM workload_identities w \
                     JOIN agent_credentials cr ON cr.workload_identity_id = w.id AND cr.kind = 'workload' \
                       AND cr.revoked_at IS NULL \
                     WHERE w.id = $1 AND w.issuer_kind <> 'wag'",
                )
                .bind(policy_id)
                .fetch_optional(c)
                .await
            })
        })
        .await
        .map_err(db_denial)?;
    let row = row.ok_or(Denial::UnknownPolicy)?;
    let parse = |r: &sql::PgRow| -> sql::Result<Policy> {
        let stored: Vec<Condition> = serde_json::from_str(r.try_get::<&str, _>("conditions")?)
            .map_err(|e| sql::Error::Decode(e.into()))?;
        Ok(Policy {
            kind: IssuerKind::parse(r.try_get("issuer_kind")?)
                .ok_or_else(|| sql::Error::Decode("unknown issuer kind".into()))?,
            issuer: r.try_get("issuer")?,
            audience: r.try_get("audience")?,
            agent_id: r.try_get("agent_id")?,
            conditions: stored,
            agent_expired: r.try_get("agent_expired")?,
        })
    };
    parse(&row).map_err(|_| Denial::Internal)
}

async fn record_exchanged(
    state: &AppState,
    org_id: Uuid,
    policy_id: Uuid,
    policy: &Policy,
    claims: &[(String, String)],
    minted: &ls_agent_token::MintedToken,
) -> Result<(), Denial> {
    let event =
        audit::workload_identity_exchanged(policy_id, policy.agent_id, &policy.issuer, claims);
    let (agent_id, jti, expires_at) = (policy.agent_id, minted.jti, minted.expires_at);
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                // Throttled: at most one write per policy per few minutes.
                sql::query(
                    "UPDATE workload_identities SET last_used_at = now() WHERE id = $1 \
                     AND (last_used_at IS NULL \
                          OR last_used_at < now() - make_interval(secs => $2))",
                )
                .bind(policy_id)
                .bind(LAST_USED_THROTTLE_SECS as f64)
                .execute(&mut *c)
                .await?;
                // Every run is a connection of its own: a new session on the mapping's
                // `workload` credential.
                let credential: Option<Uuid> = sql::query_scalar(
                    "SELECT id FROM agent_credentials WHERE workload_identity_id = $1 \
                       AND kind = 'workload' AND revoked_at IS NULL",
                )
                .bind(policy_id)
                .fetch_optional(&mut *c)
                .await?;
                super::agent_sessions::open_for_token(
                    &mut *c, org_id, agent_id, credential, false, jti, expires_at,
                )
                .await?;
                audit::append(c, org_id, &event).await?;
                Ok::<_, ApiError>(())
            })
        })
        .await
        .map_err(|e| Denial::Database(e.kind))
}

/// Best effort: a refusal is still a `401` when the ledger write fails.
async fn record_denied(
    state: &AppState,
    org_id: Uuid,
    policy_id: Uuid,
    policy: &Policy,
    reason: &'static str,
    claims: &[(String, String)],
) {
    let code = ls_audit::Code::try_new(reason).unwrap_or(ls_audit::Code::new("refused"));
    let event = audit::workload_identity_denied(
        policy_id,
        Some(policy.agent_id),
        &policy.issuer,
        code,
        claims,
    );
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

/// Records the token's `jti` and reports whether it was already used. Without a `jti` there is
/// nothing to remember (best effort, design decision 6). The entry lives as long as the token
/// would still verify (`exp` plus the verifier's leeway).
fn is_replay(
    abuse: &crate::auth::abuse::AbuseGuard,
    issuer: &str,
    claims: &serde_json::Map<String, serde_json::Value>,
) -> bool {
    let Some(jti) = claims.get("jti").and_then(|v| v.as_str()) else {
        return false;
    };
    let exp = claims
        .get("exp")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let ttl = Duration::from_secs(
        exp.saturating_add(crate::auth::external::LEEWAY_SECS)
            .saturating_sub(now),
    );
    !abuse.first_use(issuer, jti, ttl)
}

/// `(claim, value)` for the string claims the policy names, nothing else from the token.
fn named_claim_pairs(
    conditions: &[Condition],
    claims: &serde_json::Map<String, serde_json::Value>,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for c in conditions {
        if out.iter().any(|(n, _)| *n == c.claim) {
            continue;
        }
        if let Some(v) = claims.get(&c.claim).and_then(|v| v.as_str()) {
            out.push((c.claim.clone(), v.to_owned()));
        }
    }
    out
}

/// `claim=value` pairs for the claims the policy names, nothing else from the token.
fn named_claims(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(n, v)| format!("{n}={v}"))
        .collect::<Vec<_>>()
        .join(" ")
}
