//! `POST /v1/service-account-tokens`: a CI job, a server or Terraform trades its platform's identity token for a
//! 15-minute service account token (ci-and-terminal-secrets.md, "How a value is read").
//!
//! The body names a trust by its handle, which is not a secret. The identity token is verified against that trust's
//! issuer and this server's own address, and its claims must be exactly those the trust pins. The handle opens the
//! workspace under row-level security before anything else is read.
//!
//! **One identity token gives one full token.** Its first use is remembered in the database, so on every instance. A
//! repeat still signs in, because Terraform starts more than once with the same token, but the token it gets says so
//! (`first: false`) and can never read a value or send one out. A token without a `jti` cannot be remembered, so it
//! counts as a repeat.
//!
//! `POST /v1/service-account-tokens/api-key` is for a server whose platform gives it no identity token: it trades one of
//! the account's API keys. That token only reads, and only what it is sealed for: on the management routes the key is
//! sent itself. A user's key is no way in here.
//!
//! Every refusal after the body parses is the same `401`; the reason is on the span and in the audit log. The identity
//! token itself reaches neither.

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use time::OffsetDateTime;
use tracing::Instrument;
use utoipa::ToSchema;
use uuid::Uuid;

use super::agents::no_store;
use super::extract::SecretJson;
use super::responses::TokenErrors;
use super::service_account_trusts::{audience, spec};
use super::workload_tokens::Peer;
use crate::agent_token::{MintedToken, ServiceGrant, key_fingerprint};
use crate::api_keys::{self, KeyInput, KeyOwner};
use crate::app::AppState;
use crate::audit;
use crate::auth::external::{ExternalToken, LEEWAY_SECS, TrustAnchor};
use crate::caller::Caller;
use crate::db::sql::{self, PgConnection, Row};
use crate::problem::{ApiError, Kind};
use crate::service_trust::Trusted;
use crate::share_rewrap::LINK_PUBLIC_KEY_LEN;
use crate::workload;

/// How much longer than it verifies an identity token is remembered: the database's clock may be ahead of this server's.
const CLOCK_MARGIN_SECS: i64 = 300;

/// What a job sends to sign in. No `Debug`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceAccountTokenRequest {
    /// The trust's handle (`lst_...`). Not a secret.
    pub trust: String,
    /// The platform's identity token, made for this server's own address. Never stored or logged.
    #[schema(value_type = String, format = Password, write_only)]
    pub token: ExternalToken,
    /// The X-Wing public key, in base64, of a key pair the job made and keeps in memory. Values are sealed only to it.
    /// Without one the token can read no value.
    #[serde(default)]
    pub public_key: Option<String>,
}

/// What a server without an identity token sends to sign in. No `Debug`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceAccountKeyTokenRequest {
    /// The service account's API key (`lssk_...`). Never stored or logged.
    #[schema(value_type = String, format = Password, write_only)]
    pub api_key: KeyInput,
    /// The X-Wing public key, in base64, of a key pair the caller made and keeps in memory. Values are sealed only to it.
    pub public_key: String,
}

/// A 15-minute token of a service account.
#[derive(Serialize, ToSchema)]
pub struct ServiceAccountToken {
    pub access_token: String,
    /// Always `Bearer`.
    pub token_type: &'static str,
    /// Seconds until it ends.
    pub expires_in: u64,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub expires_at: OffsetDateTime,
    /// Whether this was the first use of the identity token; always `true` for an API key. A token given on a repeat can never read a secret's value
    /// or send one out.
    pub first_use: bool,
}

#[utoipa::path(
    post,
    path = "/v1/service-account-tokens",
    operation_id = "create_service_account_token",
    tag = "service-accounts",
    summary = "Sign in as a service account with a CI platform's identity token",
    description = "Verifies the identity token against the trust's issuer and this server's own address, checks the claims the trust pins, and returns a 15-minute token. An unknown trust, a token that is invalid or does not match, a paused account and an unreachable issuer are all the same `401`.",
    request_body = ServiceAccountTokenRequest,
    responses(
        (status = 200, description = "A token", body = ServiceAccountToken,
            headers(("Cache-Control" = String, description = "`no-store`"))),
        TokenErrors,
    ),
)]
pub async fn exchange(
    State(state): State<AppState>,
    peer: Peer,
    SecretJson(input): SecretJson<ServiceAccountTokenRequest>,
) -> Result<Response, ApiError> {
    let key = input.public_key.as_deref().map(fingerprint).transpose()?;
    let span = tracing::info_span!(
        "exchange_service_account_token",
        trust_id = tracing::field::Empty,
        org_id = tracing::field::Empty,
        outcome = tracing::field::Empty,
        reason = tracing::field::Empty,
    );
    let (minted, first_use) = run(&state, peer.address(), input, key)
        .instrument(span.clone())
        .await
        .inspect_err(|r| {
            span.record("outcome", "denied")
                .record("reason", r.reason());
            tracing::info!(parent: &span, reason = r.reason(), "service account sign-in refused");
        })
        .map_err(Refusal::into_error)?;
    span.record("outcome", "ok");
    tracing::info!(parent: &span, "service account signed in");
    Ok(answer(minted, first_use))
}

fn answer(minted: MintedToken, first_use: bool) -> Response {
    no_store(
        Json(ServiceAccountToken {
            access_token: minted.token,
            token_type: "Bearer",
            expires_in: minted.ttl.as_secs(),
            expires_at: minted.expires_at,
            first_use,
        })
        .into_response(),
    )
}

#[utoipa::path(
    post,
    path = "/v1/service-account-tokens/api-key",
    operation_id = "create_service_account_token_from_key",
    tag = "service-accounts",
    summary = "Sign in as a service account with its API key, to read secrets",
    description = "For a server whose platform gives it no identity token. Returns a 15-minute token for `POST /v1/service-account-reads` and nothing else: on the other routes send the key itself. It reads production environments only if the key was made for that. An unknown, ended or revoked key, a user's key, an address the key may not be used from and a paused account are all the same `401`.",
    request_body = ServiceAccountKeyTokenRequest,
    responses(
        (status = 200, description = "A token", body = ServiceAccountToken,
            headers(("Cache-Control" = String, description = "`no-store`"))),
        TokenErrors,
    ),
)]
pub async fn exchange_key(
    State(state): State<AppState>,
    peer: Peer,
    from: Caller,
    SecretJson(input): SecretJson<ServiceAccountKeyTokenRequest>,
) -> Result<Response, ApiError> {
    let key = fingerprint(&input.public_key)?;
    let span = tracing::info_span!(
        "exchange_service_account_key",
        api_key_id = tracing::field::Empty,
        org_id = tracing::field::Empty,
        outcome = tracing::field::Empty,
        reason = tracing::field::Empty,
    );
    let ip = from.ip.as_deref().and_then(|ip| ip.parse().ok());
    let minted = run_key(&state, peer.address(), ip, input, key)
        .instrument(span.clone())
        .await
        .inspect_err(|r| {
            span.record("outcome", "denied")
                .record("reason", r.reason());
            tracing::info!(parent: &span, reason = r.reason(), "service account sign-in refused");
        })
        .map_err(Refusal::into_error)?;
    span.record("outcome", "ok");
    tracing::info!(parent: &span, "service account signed in");
    Ok(answer(minted, true))
}

async fn run_key(
    state: &AppState,
    source: Option<IpAddr>,
    ip: Option<IpAddr>,
    input: ServiceAccountKeyTokenRequest,
    public_key: String,
) -> Result<MintedToken, Refusal> {
    let signer = state.agent_signer().ok_or(Refusal::NotConfigured)?;
    // As for an identity token: limits first, and no ledger write for them.
    let limits = state.workload_abuse();
    if source.is_some_and(|ip| !limits.allow_source(ip)) {
        return Err(Refusal::RateLimited("rate_limit_source"));
    }
    let presented = input.api_key.parse().ok_or(Refusal::Malformed)?;
    drop(input);
    let org_id = presented.org_id;
    let database = |e: ApiError| Refusal::Database(e.kind);
    let found = api_keys::find(state, presented, ip)
        .await
        .map_err(database)?
        .ok_or(Refusal::UnknownKey)?;
    let (KeyOwner::ServiceAccount(account), id) = (found.owner, found.through.id()) else {
        return Err(Refusal::UserKey);
    };
    let span = tracing::Span::current();
    span.record("org_id", tracing::field::display(org_id));
    span.record("api_key_id", tracing::field::display(id));
    if !limits.allow_policy(id) {
        return Err(Refusal::RateLimited("rate_limit_policy"));
    }
    let refusal = match (found.on, found.address_ok) {
        (false, _) => Some(Refusal::Paused),
        (_, false) => Some(Refusal::Address),
        _ => None,
    };
    if let Some(refusal) = refusal {
        let reason = ls_audit::Code::new(refusal.reason());
        let event = audit::service_account_key_refused(account, id, reason);
        store_refusal(state, org_id, event).await;
        return Err(refusal);
    }
    let event = audit::service_account_key_signed_in(account, id);
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                audit::append(c, org_id, &event).await?;
                Ok::<_, ApiError>(())
            })
        })
        .await
        .map_err(database)?;
    // Whether the key and the account still work, and what they may read, is asked again at the read.
    let grant = ServiceGrant {
        service_account: account,
        org: org_id,
        trust: id,
        first: true,
        key: Some(public_key),
        run: None,
    };
    signer
        .mint_service(grant, OffsetDateTime::now_utc())
        .map_err(|_| Refusal::Internal)
}

/// The base64url SHA-256 of a public key values can be sealed to.
fn fingerprint(public_key: &str) -> Result<String, ApiError> {
    let key = STANDARD
        .decode(public_key)
        .ok()
        .filter(|k| k.len() == LINK_PUBLIC_KEY_LEN)
        .ok_or_else(|| ApiError::validation("`public_key` is not an X-Wing public key"))?;
    Ok(key_fingerprint(&key))
}

/// Why a sign-in failed: on the span and in the audit log, never in the answer.
enum Refusal {
    NotConfigured,
    /// The handle did not parse.
    Malformed,
    UnknownTrust,
    /// The verifier refused the identity token (its static label).
    Token(&'static str),
    /// The token verified but is not the job the trust names.
    Claims,
    /// `rate_limit_source` or `rate_limit_policy`.
    RateLimited(&'static str),
    /// The trust let in as many jobs as it may in a minute. Told as it is: the caller proved who it is.
    Busy,
    Paused,
    /// No key that works has this text.
    UnknownKey,
    /// A key that acts as a user.
    UserKey,
    /// The key may not be used from this address.
    Address,
    Database(Kind),
    Internal,
}

impl Refusal {
    fn reason(&self) -> &'static str {
        match self {
            Self::NotConfigured => "not_configured",
            Self::Malformed => "malformed",
            Self::UnknownTrust => "unknown_trust",
            Self::Token(label) | Self::RateLimited(label) => label,
            Self::Claims => "claims",
            Self::Busy => "rate_limit_policy",
            Self::Paused => "paused",
            Self::UnknownKey => "unknown_key",
            Self::UserKey => "user_key",
            Self::Address => "address",
            Self::Database(_) => "database_error",
            Self::Internal => "internal_error",
        }
    }

    fn into_error(self) -> ApiError {
        match self {
            Self::NotConfigured => ApiError::new(
                Kind::Unavailable,
                "service account sign-in is not configured",
            ),
            Self::Busy => ApiError::new(
                Kind::TooManyRequests,
                "Too many sign-ins with this trust in the last minute. Wait and try again.",
            ),
            Self::Database(kind) => ApiError::bare(kind),
            Self::Internal => ApiError::bare(Kind::Internal),
            _ => ApiError::unauthenticated(),
        }
    }
}

/// The stored trust, as a sign-in needs it.
struct Trust {
    id: Uuid,
    account: Uuid,
    issuer: String,
    trusted: Trusted,
    paused: bool,
}

async fn run(
    state: &AppState,
    source: Option<IpAddr>,
    input: ServiceAccountTokenRequest,
    key: Option<String>,
) -> Result<(MintedToken, bool), Refusal> {
    let (Some(signer), Some(verifier), Some(audience)) = (
        state.agent_signer(),
        state.workload_verifier(),
        audience(state),
    ) else {
        return Err(Refusal::NotConfigured);
    };
    // The caller's own limit runs before any database or issuer work.
    let limits = state.workload_abuse();
    if source.is_some_and(|ip| !limits.allow_source(ip)) {
        return Err(Refusal::RateLimited("rate_limit_source"));
    }
    let (org_id, id) = workload::parse_trust_handle(&input.trust).ok_or(Refusal::Malformed)?;
    let span = tracing::Span::current();
    span.record("trust_id", tracing::field::display(id));
    span.record("org_id", tracing::field::display(org_id));

    let trust = load(state, org_id, id).await?;
    let anchor = TrustAnchor {
        issuer: &trust.issuer,
        audience: &audience,
    };
    let verified = verifier.verify_external(&input.token, anchor).await;
    drop(input);
    // Nothing from a token that did not verify is recorded.
    let mut named = Vec::new();
    let refused = match &verified {
        Err(r) => Some(Refusal::Token(r.0)),
        Ok(claims) => {
            named = trust.trusted.named(&claims.0);
            if !trust.trusted.accepts(&claims.0) {
                Some(Refusal::Claims)
            } else if trust.paused {
                Some(Refusal::Paused)
            } else {
                None
            }
        }
    };
    // The trust's limits come after the check, and refusals have their own: its handle is no secret, so whoever knows it
    // could otherwise keep the real jobs out. A flood of refusals does not become ledger writes.
    if let Some(refusal) = refused {
        if limits.allow_refusal(id) {
            record_refused(state, org_id, &trust, refusal.reason(), &named).await;
        }
        return Err(refusal);
    }
    if !limits.allow_policy(id) {
        return Err(Refusal::Busy);
    }
    let used = verified
        .ok()
        .and_then(|c| identity_use(&trust.issuer, &c.0));
    let first = remember(state, org_id, &trust, used, &named).await?;
    let grant = ServiceGrant {
        service_account: trust.account,
        org: org_id,
        trust: trust.id,
        first,
        key,
        run: audit::claims_text(&named).map(|t| t.as_str().to_owned()),
    };
    let minted = signer
        .mint_service(grant, OffsetDateTime::now_utc())
        .map_err(|_| Refusal::Internal)?;
    Ok((minted, first))
}

async fn load(state: &AppState, org_id: Uuid, id: Uuid) -> Result<Trust, Refusal> {
    let row = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                sql::query(
                    "SELECT t.service_account_id, t.issuer, t.spec::text AS spec, \
                            a.paused_at IS NOT NULL AS paused \
                     FROM service_account_trusts t \
                     JOIN service_accounts a ON a.id = t.service_account_id WHERE t.id = $1",
                )
                .bind(id)
                .fetch_optional(c)
                .await
            })
        })
        .await
        .map_err(|e| Refusal::Database(ApiError::from(e).kind))?
        .ok_or(Refusal::UnknownTrust)?;
    let read = || -> sql::Result<Trust> {
        Ok(Trust {
            id,
            account: row.try_get("service_account_id")?,
            issuer: row.try_get("issuer")?,
            trusted: spec(&row)?,
            paused: row.try_get("paused")?,
        })
    };
    read().map_err(|_| Refusal::Internal)
}

/// What to remember of a verified identity token: a digest of its issuer and `jti`, and when it stops verifying.
/// `None` without a `jti`.
fn identity_use(issuer: &str, claims: &Map<String, Value>) -> Option<([u8; 32], i64)> {
    let jti = claims.get("jti")?.as_str().filter(|j| !j.is_empty())?;
    let exp = claims.get("exp")?.as_i64()?;
    let mut h = Sha256::new();
    h.update(issuer.as_bytes());
    h.update([0]);
    h.update(jti.as_bytes());
    let ends = exp.saturating_add(i64::try_from(LEEWAY_SECS).ok()? + CLOCK_MARGIN_SECS);
    Some((h.finalize().into(), ends))
}

/// Records the sign-in, and says whether the identity token was new. The token is returned only once this is stored.
async fn remember(
    state: &AppState,
    org_id: Uuid,
    trust: &Trust,
    used: Option<([u8; 32], i64)>,
    named: &[(String, String)],
) -> Result<bool, Refusal> {
    let event = audit::service_account_signed_in(trust.account, trust.id, &trust.issuer, named);
    let (id, account) = (trust.id, trust.account);
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                // The account may have been paused, or the trust removed, while the token was verified.
                let live: Option<i32> = sql::query_scalar(
                    "SELECT 1 FROM service_account_trusts t JOIN service_accounts a ON a.id = t.service_account_id \
                     WHERE t.id = $1 AND a.paused_at IS NULL",
                )
                .bind(id)
                .fetch_optional(&mut *c)
                .await?;
                if live.is_none() {
                    return Err(ApiError::unauthenticated());
                }
                let first = match used {
                    Some((digest, ends)) => first_use(c, org_id, digest, ends).await?,
                    None => false,
                };
                for statement in [
                    "UPDATE service_account_trusts SET last_used_at = now() WHERE id = $1",
                    "UPDATE service_accounts SET last_used_at = now() WHERE id = $1",
                ]
                .into_iter()
                .zip([id, account])
                {
                    sql::query(statement.0)
                        .bind(statement.1)
                        .execute(&mut *c)
                        .await?;
                }
                audit::append(c, org_id, &event).await?;
                Ok::<_, ApiError>(first)
            })
        })
        .await
        .map_err(|e| match e.kind {
            Kind::Unauthenticated => Refusal::Paused,
            kind => Refusal::Database(kind),
        })
}

/// Whether nobody used this identity token before. Two sign-ins at once wait for each other on the primary key.
async fn first_use(
    c: &mut PgConnection,
    org_id: Uuid,
    digest: [u8; 32],
    ends: i64,
) -> Result<bool, ApiError> {
    sql::query("DELETE FROM identity_token_uses WHERE expires_at < now()")
        .execute(&mut *c)
        .await?;
    let added = sql::query(
        "INSERT INTO identity_token_uses (org_id, digest, expires_at) \
         VALUES ($1, $2, to_timestamp($3)) ON CONFLICT DO NOTHING",
    )
    .bind(org_id)
    .bind(&digest[..])
    .bind(ends as f64)
    .execute(&mut *c)
    .await?;
    Ok(added.rows_affected() == 1)
}

async fn record_refused(
    state: &AppState,
    org_id: Uuid,
    trust: &Trust,
    reason: &'static str,
    named: &[(String, String)],
) {
    let reason = ls_audit::Code::try_new(reason).unwrap_or(ls_audit::Code::new("refused"));
    let event = audit::service_account_sign_in_refused(
        trust.account,
        trust.id,
        &trust.issuer,
        reason,
        named,
    );
    store_refusal(state, org_id, event).await;
}

/// Best effort: a refusal stays a `401` when it cannot be recorded.
async fn store_refusal(state: &AppState, org_id: Uuid, event: ls_audit::Event) {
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
        tracing::warn!(org_id = %org_id, error.type = e.error_type(), error.source = e.source_line(), "service account sign-in refusal could not be recorded");
    }
}
