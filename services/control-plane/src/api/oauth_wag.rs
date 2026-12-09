//! The Workload Authorization Grant at `/v1/oauth/token` (roadmap
//! docs/design/workload-authorization-grant.md, slice W1; draft-carleton-workload-authz-grant-02,
//! the MCP "Workload Identity Federation" extension).
//!
//! An agent platform signs a short-lived JWT (`typ: oauth-wag+jwt`) saying "this is my agent
//! `sub`"; the agent posts it with `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, the
//! `assertion` and the `resource` (RFC 8707) it wants. No client registration, no stored secret, no
//! refresh token. A workspace trusts a platform with a `wag` workload identity: the platform's
//! issuer, optional conditions, and the Locksmith agent its agents sign in as. Grants stay the only
//! thing deciding what that agent may do.
//!
//! Order: resource, registrations by the grant's issuer (only stored issuers are ever fetched),
//! signature and the WAG claim rules, the workspace (`aud_tenant` when several registered the
//! issuer), exactly one matching registration, single-use `jti`, then the ledger, then the token.
//! The assertion is held in [`ExternalToken`] and never logged; refusals are OAuth error objects
//! with static descriptions.

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
use crate::app::{AgentOAuth, AppState};
use crate::audit;
use crate::auth::external::{self, ExternalToken, TrustAnchor};
use crate::db::sql::{self, Row};
use crate::problem::{ApiError, Kind};
use crate::workload::{self, Condition};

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

/// One `wag` registration of the matched workspace.
struct Registration {
    id: Uuid,
    agent_id: Uuid,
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
        org.id = tracing::field::Empty,
        policy.id = tracing::field::Empty,
        agent.id = tracing::field::Empty,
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
    let resource = resource.ok_or(Refusal {
        error: "invalid_request",
        description: "resource is required: the Locksmith MCP URL",
        reason: "no_resource",
    })?;
    if !resource_allowed(oauth, resource.expose_secret()) {
        return Err(Refusal {
            error: "invalid_target",
            description: "resource must be this Locksmith gateway's MCP URL (<gateway>/mcp or a path under it)",
            reason: "resource",
        }
        .into());
    }
    let assertion = assertion.ok_or(Refusal {
        error: "invalid_request",
        description: "assertion is required",
        reason: "no_assertion",
    })?;
    let issuer = external::peek_issuer(&assertion).ok_or(grant("malformed", UNTRUSTED))?;

    // Which workspaces trust this issuer. Only an issuer found here is ever fetched.
    let lookup = issuer.clone();
    let candidates: Vec<(Uuid, Uuid)> = state
        .db()
        .without_org(move |c| {
            Box::pin(async move {
                sql::query_as("SELECT org_id, id FROM wag_registrations($1)")
                    .bind(lookup)
                    .fetch_all(c)
                    .await
            })
        })
        .await?;
    let Some(&(_, first)) = candidates.first() else {
        return Err(grant("unknown_issuer", UNTRUSTED).into());
    };
    // One bucket per issuer (its first registration): bounds verification work per platform.
    if !state.workload_abuse().allow_policy(first) {
        return Err(grant(
            "rate_limit_issuer",
            "too many grants from this issuer; retry later",
        )
        .into());
    }

    let claims = verifier
        .verify_wag(
            &assertion,
            TrustAnchor {
                issuer: &issuer,
                audience: &oauth.issuer,
            },
        )
        .await
        .map_err(|refused| grant(refused.0, UNTRUSTED))?;
    drop(assertion);
    let claims = claims.0;

    let org_id = workspace(state, &candidates, &claims).await?;
    let span = tracing::Span::current();
    span.record("org.id", tracing::field::display(org_id));

    let registrations = load(state, org_id, issuer.clone()).await?;
    let as_value = Value::Object(claims.clone());
    let mut matching = registrations
        .iter()
        .filter(|r| r.conditions.is_empty() || workload::matches(&r.conditions, &as_value));
    let (Some(reg), None) = (matching.next(), matching.next()) else {
        let (reason, description) = if registrations
            .iter()
            .any(|r| r.conditions.is_empty() || workload::matches(&r.conditions, &as_value))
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
    span.record("policy.id", tracing::field::display(reg.id));
    span.record("agent.id", tracing::field::display(reg.agent_id));

    let pairs = recorded(&claims);
    if is_replay(state, &issuer, &claims) {
        denied(state, org_id, reg, &issuer, "replay", &pairs).await;
        return Err(grant(
            "replay",
            "this grant was already used; the platform signs a new one",
        )
        .into());
    }
    let minted = signer
        .mint(reg.agent_id, org_id, OffsetDateTime::now_utc())
        .map_err(|_| ApiError::bare(Kind::Internal))?;
    // The token is only returned once the sign-in is on the ledger (fail closed).
    let event = audit::workload_identity_exchanged(reg.id, reg.agent_id, &issuer, &pairs);
    let policy_id = reg.id;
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
                audit::append(c, org_id, &event).await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(minted)
}

/// The workspace the grant signs in to. With `aud_tenant` (the platform's name for the customer's
/// Locksmith account), it must be the public id of a workspace that registered the issuer.
/// Without it, exactly one workspace may have registered the issuer.
async fn workspace(
    state: &AppState,
    candidates: &[(Uuid, Uuid)],
    claims: &Map<String, Value>,
) -> Result<Uuid, Failure> {
    let mut orgs: Vec<Uuid> = candidates.iter().map(|(o, _)| *o).collect();
    orgs.dedup();
    match claims.get("aud_tenant") {
        Some(Value::String(tenant)) => {
            let tenant = tenant.clone();
            let found: Option<Uuid> = state
                .db()
                .without_org(move |c| {
                    Box::pin(async move {
                        sql::query_scalar("SELECT org_of_public_id($1)")
                            .bind(tenant)
                            .fetch_one(c)
                            .await
                    })
                })
                .await?;
            match found {
                Some(org) if orgs.contains(&org) => Ok(org),
                _ => Err(grant(
                    "aud_tenant",
                    "aud_tenant is not a Locksmith workspace that trusts this issuer; set it to the workspace id (org_...) shown with the workload identity",
                )
                .into()),
            }
        }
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
                    "SELECT id, agent_id, conditions::text AS conditions FROM workload_identities \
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
                agent_id: r.try_get("agent_id")?,
                conditions,
            })
        })
        .collect::<sql::Result<Vec<_>>>()
        .map_err(Failure::from)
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
    let code = ls_audit::Code::try_new(reason).unwrap_or(ls_audit::Code::new("refused"));
    let event = audit::workload_identity_denied(reg.id, reg.agent_id, issuer, code, claims);
    let result = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                audit::append(c, org_id, &event).await?;
                Ok::<_, ApiError>(())
            })
        })
        .await;
    if result.is_err() {
        tracing::warn!("workload_identity.denied event could not be recorded");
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

/// Records the grant's `jti` until it could no longer verify; `true` when it was already used.
fn is_replay(state: &AppState, issuer: &str, claims: &Map<String, Value>) -> bool {
    let Some(jti) = claims.get("jti").and_then(Value::as_str) else {
        return true;
    };
    let exp = claims.get("exp").and_then(Value::as_u64).unwrap_or(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let ttl = Duration::from_secs(
        exp.saturating_add(external::LEEWAY_SECS)
            .saturating_sub(now),
    );
    !state.workload_abuse().first_use(issuer, jti, ttl)
}

/// The gateway's base URL: `LOCKSMITH_GATEWAY_URL`, or else the issuer's origin when the issuer is
/// served by the gateway (`<gateway>/v1/oauth`).
fn gateway_base(oauth: &AgentOAuth) -> Option<Url> {
    let raw = oauth
        .gateway_url
        .clone()
        .or_else(|| oauth.issuer.strip_suffix("/v1/oauth").map(str::to_owned))?;
    Url::parse(raw.trim_end_matches('/')).ok()
}

/// `resource` is the gateway's `/mcp` or a path under it, on the same origin, with no query,
/// fragment or credentials.
fn resource_allowed(oauth: &AgentOAuth, resource: &str) -> bool {
    if resource.len() > MAX_RESOURCE {
        return false;
    }
    let (Some(base), Ok(asked)) = (gateway_base(oauth), Url::parse(resource)) else {
        return false;
    };
    if asked.origin() != base.origin()
        || asked.query().is_some()
        || asked.fragment().is_some()
        || !asked.username().is_empty()
        || asked.password().is_some()
    {
        return false;
    }
    let mcp = format!("{}/mcp", base.path().trim_end_matches('/'));
    let path = asked.path().trim_end_matches('/');
    path == mcp
        || path
            .strip_prefix(&mcp)
            .is_some_and(|rest| rest.starts_with('/') && !rest.split('/').any(|s| s == ".."))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oauth(issuer: &str, gateway: Option<&str>) -> AgentOAuth {
        let mut o = AgentOAuth::new("https://console.example", Some(issuer));
        o.gateway_url = gateway.map(str::to_owned);
        o
    }

    #[test]
    fn wag_resource_is_the_gateway_mcp_endpoint() {
        let o = oauth("https://gw.example/v1/oauth", None);
        assert!(resource_allowed(&o, "https://gw.example/mcp"));
        assert!(resource_allowed(&o, "https://gw.example/mcp/"));
        assert!(resource_allowed(
            &o,
            "https://gw.example/mcp/upstream/tickets"
        ));
        assert!(!resource_allowed(&o, "https://gw.example/mcpx"));
        assert!(!resource_allowed(&o, "https://gw.example/v1/secrets"));
        assert!(!resource_allowed(&o, "https://evil.example/mcp"));
        assert!(!resource_allowed(&o, "https://gw.example/mcp?x=1"));
        assert!(!resource_allowed(&o, "https://u:p@gw.example/mcp"));
        assert!(!resource_allowed(&o, "http://gw.example/mcp"));
        assert!(!resource_allowed(&o, "not a url"));
    }

    #[test]
    fn wag_resource_uses_the_gateway_url_when_set() {
        let o = oauth(
            "https://console.example/v1/oauth",
            Some("https://gateway.example/base/"),
        );
        assert!(resource_allowed(&o, "https://gateway.example/base/mcp"));
        assert!(!resource_allowed(&o, "https://console.example/mcp"));
        // Without a gateway URL, an issuer not ending in /v1/oauth names no gateway.
        let o = oauth("https://as.example/oauth", None);
        assert!(!resource_allowed(&o, "https://as.example/mcp"));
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
