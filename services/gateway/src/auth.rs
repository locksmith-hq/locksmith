//! Agent authentication (S4 task 2.1): every `/v1` call carries an agent token, a post-quantum JWT (ML-DSA-44 + Ed25519) the
//! control plane mints (S4 design decision 1), verified here through the control plane's JWKS.
//!
//! - The bearer credential is parsed by [`ls_service::auth::bearer`], the one bearer parser
//!   (scheme case-insensitive).
//! - Claims and validation come from [`ls_agent_token`]: `ML-DSA-44-Ed25519` only, audience
//!   `gateway`, `exp` enforced with its leeway. The token's `org` must be the org this gateway
//!   serves.
//! - Keys come from `GET /.well-known/jwks.json` and are cached by `kid`. The set is refetched
//!   when it is older than [`JwksSettings::refresh_after`], or when a token names an unknown
//!   `kid`, at most once per [`JwksSettings::min_refetch_interval`] (an attacker sending random
//!   `kid`s cannot turn the gateway into a JWKS flood). Concurrent refetches are coalesced.
//! - Rotation by `kid`: a key that disappears from the JWKS is kept for
//!   [`JwksSettings::retain_retired`] (default: token lifetime plus leeway), so tokens minted just
//!   before a rotation stay valid until they expire. The control plane publishes only its current
//!   key; this overlap is what keeps rotation seamless. Honest trade-off: a key removed because it
//!   leaked is also honoured for that window.
//! - A failed fetch keeps the cached keys (availability); it never empties the cache.
//! - Until a set was read (the gateway started before the control plane), and when the fetch for an unknown `kid`
//!   failed, nothing can be said about a token: it is refused as [`AuthError::AccessUnavailable`], a `503` to retry,
//!   never as a bad one. Without a set the next fetch waits only [`RETRY_WITHOUT_KEYS`].
//!
//! Errors are an enum of reasons, never token text. Nothing here logs a token.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, header};
use ls_agent_token::composite::VerifyingKey as DecodingKey;
use ls_agent_token::{self as agent_token, Jwk, VerifyError};
use serde::Deserialize;
use url::Url;
use uuid::Uuid;

use crate::agent_access::{AccessCheck, AccessError, ConversationSink, Refusal, SessionReporter};
use crate::decrypt::BoxFuture;
use crate::http_client;
use crate::session::{OwnId, Said, Session};

/// Where the control plane publishes the agent-token keys, relative to its base URL.
pub const JWKS_PATH: &str = ".well-known/jwks.json";

/// Longest accepted token. A minted token is about 400 bytes.
const MAX_TOKEN_BYTES: usize = agent_token::MAX_TOKEN_BYTES;
/// Largest JWKS response read.
const MAX_JWKS_RESPONSE: usize = 64 * 1024;
/// Most keys kept at once (current, plus retired keys inside their overlap window).
const MAX_KEYS: usize = 32;

/// How soon a failed fetch is tried again while no key set was ever read: every agent is refused until then.
const RETRY_WITHOUT_KEYS: Duration = Duration::from_millis(500);

/// The verified caller: the agent and its org. Ids only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentIdentity {
    pub agent_id: Uuid,
    pub org_id: Uuid,
    pub session: Session,
}

/// Why a caller was refused; none carries token text. `relay::auth_refused` says how each is answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// No `Authorization: Bearer` credential.
    Missing,
    /// Not a JWT, oversized, no `kid`, or claims of the wrong shape.
    Malformed,
    /// No key with the token's `kid` (after a refetch, if one was allowed).
    UnknownKey,
    BadSignature,
    Expired,
    WrongAudience,
    /// A valid token for an org this gateway does not serve.
    WrongOrg,
    /// The org's agents are paused (T8).
    Paused,
    /// This token's session was revoked (T8).
    Revoked,
    /// The agent is blocked from the console for now.
    Blocked,
    /// The person who connected the agent is no longer a member of the workspace.
    Removed,
    /// The account of the person who connected the agent is suspended.
    Suspended,
    /// A workspace hold stops agents or the relay (quota, billing, quarantine).
    Held,
    /// The signing keys, or the pause and revoke state, could not be read: refused (fail closed, T8).
    AccessUnavailable,
}

impl AuthError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Malformed => "malformed",
            Self::UnknownKey => "unknown_key",
            Self::BadSignature => "bad_signature",
            Self::Expired => "expired",
            Self::WrongAudience => "wrong_audience",
            Self::WrongOrg => "wrong_org",
            Self::Paused => "agents_paused",
            Self::Revoked => "session_revoked",
            Self::Blocked => "agent_blocked",
            Self::Removed => "member_removed",
            Self::Suspended => "account_suspended",
            Self::Held => "workspace_held",
            Self::AccessUnavailable => "access_unavailable",
        }
    }
}

/// Why an agent the MCP endpoint keeps connected is blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Block {
    /// A workspace admin blocked the agent, or its person's agents, for now.
    Admin,
    /// The person who connected the agent is no longer a member of the workspace.
    Removed,
    /// The account of the person who connected the agent is suspended.
    Suspended,
}

fn refused(r: Refusal) -> AuthError {
    match r {
        Refusal::Paused => AuthError::Paused,
        Refusal::Revoked => AuthError::Revoked,
        Refusal::Blocked => AuthError::Blocked,
        Refusal::Removed => AuthError::Removed,
        Refusal::Suspended => AuthError::Suspended,
        Refusal::Held => AuthError::Held,
        Refusal::Unavailable => AuthError::AccessUnavailable,
    }
}

/// The JWKS could not be fetched. Carries nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JwksError;

/// Fetches the published key set.
pub trait JwksSource: Send + Sync {
    fn fetch(&self) -> BoxFuture<'_, Result<Vec<Jwk>, JwksError>>;
}

/// The control plane's `/.well-known/jwks.json`, over the gateway's standard client.
pub struct HttpJwks {
    client: reqwest::Client,
    url: Url,
    sigv4: Option<std::sync::Arc<crate::aws_sign::AwsSigner>>,
}

impl HttpJwks {
    /// `control_plane` is the control plane's base URL.
    pub fn new(control_plane: &Url) -> Result<Self, http_client::ClientBuildError> {
        let url = control_plane
            .join(JWKS_PATH)
            .map_err(|_| http_client::ClientBuildError)?;
        let client = http_client::build(Duration::from_secs(2), Duration::from_secs(5), None)?;
        Ok(Self {
            client,
            url,
            sigv4: None,
        })
    }

    /// Sign the fetch with SigV4 (a control plane behind an `AWS_IAM` endpoint).
    pub fn with_sigv4(mut self, signer: std::sync::Arc<crate::aws_sign::AwsSigner>) -> Self {
        self.sigv4 = Some(signer);
        self
    }

    async fn get(&self) -> Result<Vec<Jwk>, JwksError> {
        let mut req = self.client.get(self.url.clone());
        if let Some(signer) = &self.sigv4 {
            let now = std::time::SystemTime::now();
            for (k, v) in signer.sign(&reqwest::Method::GET, &self.url, &[], &[], now) {
                req = req.header(k, v);
            }
        }
        let resp = req.send().await.map_err(|e| {
            ls_service::telemetry::call_unanswered(
                "control_plane",
                "jwks",
                ls_http::error_type(&e),
            );
            JwksError
        })?;
        if !resp.status().is_success() {
            ls_service::telemetry::call_refused("control_plane", "jwks", resp.status().as_u16());
            return Err(JwksError);
        }
        let body = ls_http::read_capped(resp, MAX_JWKS_RESPONSE)
            .await
            .map_err(|_| JwksError)?;
        parse_jwks(&body)
    }
}

impl JwksSource for HttpJwks {
    fn fetch(&self) -> BoxFuture<'_, Result<Vec<Jwk>, JwksError>> {
        Box::pin(self.get())
    }
}

/// Parse a JWK set, skipping keys of other shapes (an RSA key next to ours is not an error).
pub fn parse_jwks(body: &[u8]) -> Result<Vec<Jwk>, JwksError> {
    #[derive(Deserialize)]
    struct RawSet {
        keys: Vec<serde_json::Value>,
    }
    let raw: RawSet = serde_json::from_slice(body).map_err(|_| JwksError)?;
    Ok(raw
        .keys
        .into_iter()
        .filter_map(|k| serde_json::from_value::<Jwk>(k).ok())
        .collect())
}

/// JWKS cache timing.
#[derive(Debug, Clone, Copy)]
pub struct JwksSettings {
    /// Refetch the set on the next request once it is this old.
    pub refresh_after: Duration,
    /// At most one fetch per this interval, whatever triggers it.
    pub min_refetch_interval: Duration,
    /// How long a key that left the JWKS is still honoured.
    pub retain_retired: Duration,
}

impl Default for JwksSettings {
    fn default() -> Self {
        Self {
            refresh_after: Duration::from_secs(5 * 60),
            min_refetch_interval: Duration::from_secs(10),
            retain_retired: agent_token::DEFAULT_TTL
                + Duration::from_secs(agent_token::LEEWAY_SECS),
        }
    }
}

struct CachedKey {
    key: Arc<DecodingKey>,
    /// When this key was first missing from a fetched set.
    retired_at: Option<Instant>,
}

#[derive(Default)]
struct KeyState {
    keys: HashMap<String, CachedKey>,
    fetched_at: Option<Instant>,
    last_attempt: Option<Instant>,
    /// The latest fetch got no set.
    failed: bool,
}

impl KeyState {
    fn lookup(&self, kid: &str, now: Instant, retain: Duration) -> Option<Arc<DecodingKey>> {
        let k = self.keys.get(kid)?;
        match k.retired_at {
            Some(at) if now.saturating_duration_since(at) >= retain => None,
            _ => Some(k.key.clone()),
        }
    }

    fn stale(&self, now: Instant, refresh_after: Duration) -> bool {
        self.fetched_at
            .is_none_or(|at| now.saturating_duration_since(at) >= refresh_after)
    }

    /// Fold a fetched set in: its keys are current, missing ones start (or continue) their
    /// retirement, and keys past the overlap window are dropped.
    fn merge(&mut self, set: Vec<Jwk>, now: Instant, retain: Duration) {
        let mut current = HashMap::new();
        for jwk in set {
            let usable = jwk.alg == agent_token::ALG && jwk.use_ == "sig" && !jwk.kid.is_empty();
            if let (true, Some(key)) = (usable, jwk.verifying_key()) {
                current.insert(jwk.kid, key);
            }
        }
        for (kid, cached) in &mut self.keys {
            if !current.contains_key(kid) && cached.retired_at.is_none() {
                cached.retired_at = Some(now);
            }
        }
        self.keys.retain(|_, k| {
            k.retired_at
                .is_none_or(|at| now.saturating_duration_since(at) < retain)
        });
        for (kid, key) in current {
            self.keys.insert(
                kid,
                CachedKey {
                    key: Arc::new(key),
                    retired_at: None,
                },
            );
        }
        // Bound memory: keep current keys first, then the most recently retired.
        if self.keys.len() > MAX_KEYS {
            let mut order: Vec<(String, Option<Instant>)> = self
                .keys
                .iter()
                .map(|(kid, k)| (kid.clone(), k.retired_at))
                .collect();
            order.sort_by(|a, b| match (a.1, b.1) {
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Less,
                (Some(_), None) => std::cmp::Ordering::Greater,
                (Some(x), Some(y)) => y.cmp(&x),
            });
            for (kid, _) in order.into_iter().skip(MAX_KEYS) {
                self.keys.remove(&kid);
            }
        }
        self.fetched_at = Some(now);
    }
}

/// Verifies agent tokens for one org, or (only to route a request to its org in the shared
/// gateway) for any org. No `Clone`; shared behind an `Arc`.
pub struct AgentAuth {
    /// `None`: any org ([`Self::any_org`]).
    org_id: Option<Uuid>,
    source: Arc<dyn JwksSource>,
    settings: JwksSettings,
    state: Mutex<KeyState>,
    /// Serialises fetches so concurrent misses share one.
    fetching: tokio::sync::Mutex<()>,
    /// The org's pause and revoked sessions (T8); without one, nobody is paused or revoked.
    access: Option<AccessCheck>,
    /// The sessions seen since the last heartbeat (T8).
    sessions: Arc<SessionReporter>,
    /// Where the conversation goes that an agent's hook says a call is of.
    conversations: Option<Arc<dyn ConversationSink>>,
}

impl AgentAuth {
    pub fn new(org_id: Uuid, source: Arc<dyn JwksSource>, settings: JwksSettings) -> Self {
        Self::with_org(Some(org_id), source, settings)
    }

    /// Verifies the token (signature, audience, expiry) of any org and reports its org. Used by
    /// the shared gateway ([`crate::tenants`]) only to pick the org a request belongs to; the
    /// org's own [`AgentAuth`] then verifies it again with the org's pause and revoke checks.
    pub fn any_org(source: Arc<dyn JwksSource>, settings: JwksSettings) -> Self {
        Self::with_org(None, source, settings)
    }

    fn with_org(org_id: Option<Uuid>, source: Arc<dyn JwksSource>, settings: JwksSettings) -> Self {
        Self {
            org_id,
            source,
            settings,
            state: Mutex::new(KeyState::default()),
            fetching: tokio::sync::Mutex::new(()),
            access: None,
            sessions: Arc::new(SessionReporter::default()),
            conversations: None,
        }
    }

    /// Refuse every token while the org's agents are paused, and each token whose session was
    /// revoked, right after verification (T8 design decision 2).
    pub fn with_access(mut self, access: AccessCheck) -> Self {
        self.access = Some(access);
        self
    }

    /// Pass on what the hooks of agents say ([`Self::name_call`]).
    pub fn with_conversations(mut self, sink: Arc<dyn ConversationSink>) -> Self {
        self.conversations = Some(sink);
        self
    }

    /// Say which conversation the next call of `agent` is of. Before the call is made, so it waits for the answer.
    pub async fn name_call(
        &self,
        agent: &AgentIdentity,
        conversation: OwnId,
        call: OwnId,
    ) -> Result<(), AccessError> {
        match &self.conversations {
            Some(sink) => sink.name_call(agent, conversation, call).await,
            None => Err(AccessError),
        }
    }

    /// The sessions seen, for the heartbeat task.
    pub fn sessions(&self) -> Arc<SessionReporter> {
        self.sessions.clone()
    }

    /// Note a session for the console's Sessions page: `kind` is `http`, `git`, `aws`, `gcp`, `ssh`,
    /// `pg` or `mcp`; `slug` the secret id it uses, or `agent` for the agent MCP endpoint.
    /// Counts one call.
    pub fn touch(&self, agent: &AgentIdentity, kind: &'static str, slug: impl Into<String>) {
        self.sessions.touch(agent, kind, slug);
    }

    /// [`Self::touch`] without counting a call: a long-lived session (Postgres) that is still open.
    pub fn keep_alive(&self, agent: &AgentIdentity, kind: &'static str, slug: impl Into<String>) {
        self.sessions.keep_alive(agent, kind, slug);
    }

    /// The T8 check alone, for a caller that already holds an identity: a short-lived
    /// credential (no `jti`, so only a pause or a block stops it) or a long-lived Postgres session.
    pub async fn check_access(&self, agent_id: Uuid, jti: Option<Uuid>) -> Result<(), AuthError> {
        let Some(access) = &self.access else {
            return Ok(());
        };
        access.check_held(agent_id, jti).await.map_err(refused)
    }

    /// The T8 check for a request by `agent_id`: as [`Self::check_access`], and a request
    /// refused because the org is paused is recorded in the audit ledger.
    pub async fn check_request(&self, agent_id: Uuid, jti: Option<Uuid>) -> Result<(), AuthError> {
        let Some(access) = &self.access else {
            return Ok(());
        };
        access.check_agent(agent_id, jti).await.map_err(refused)
    }

    /// Whether the gateway may use a key for this org's agents: refused with
    /// [`AuthError::Held`] while a hold stops the relay (a reached quota). Every path that
    /// relays a request with a key runs it after the agent was checked.
    pub async fn check_relay(&self) -> Result<(), AuthError> {
        let Some(access) = &self.access else {
            return Ok(());
        };
        access.check_relay().await.map_err(refused)
    }

    fn lock(&self) -> MutexGuard<'_, KeyState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Authenticate a request by its `Authorization: Bearer` agent token.
    pub async fn authenticate(&self, headers: &HeaderMap) -> Result<AgentIdentity, AuthError> {
        let token = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| ls_service::auth::bearer(v.as_bytes()))
            .ok_or(AuthError::Missing)?;
        let token = std::str::from_utf8(token).map_err(|_| AuthError::Malformed)?;
        let mut agent = self.verify(token).await?;
        agent.session.said = Said::by_header(headers);
        Ok(agent)
    }

    /// Verify one token: header (`ML-DSA-44-Ed25519`, a `kid`), key by `kid`, signature, audience, expiry,
    /// org.
    pub async fn verify(&self, token: &str) -> Result<AgentIdentity, AuthError> {
        self.verify_expiring(token).await.map(|(id, _)| id)
    }

    /// [`Self::verify`], also returning the token's `exp` (Unix seconds) for callers that hold a
    /// session open for longer than one request.
    pub async fn verify_expiring(&self, token: &str) -> Result<(AgentIdentity, i64), AuthError> {
        self.verify_with(token, None)
            .await
            .map(|(id, exp, _)| (id, exp))
    }

    /// [`Self::authenticate`] for the agent MCP endpoint: a blocked agent is not refused here but
    /// answered with why it is blocked ([`Block`]), so the endpoint keeps its connection and sign-in and refuses each tool call
    /// instead. A `401` there would send the client back to sign in; a `403` reads as a broken server.
    /// `path` is the MCP server asked for: a token for another one is refused.
    pub async fn authenticate_mcp(
        &self,
        headers: &HeaderMap,
        path: &str,
    ) -> Result<(AgentIdentity, Option<Block>), AuthError> {
        let token = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| ls_service::auth::bearer(v.as_bytes()))
            .ok_or(AuthError::Missing)?;
        let token = std::str::from_utf8(token).map_err(|_| AuthError::Malformed)?;
        self.verify_with(token, Some(path))
            .await
            .map(|(id, _, blocked)| (id, blocked))
    }

    /// `mcp` is the path of the MCP server the token is presented at, `None` anywhere else. Only there is a blocked
    /// agent let through, and only there does a token for one MCP server work.
    async fn verify_with(
        &self,
        token: &str,
        mcp: Option<&str>,
    ) -> Result<(AgentIdentity, i64, Option<Block>), AuthError> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(AuthError::Malformed);
        }
        let header = agent_token::header(token).map_err(|_| AuthError::Malformed)?;
        if header.alg != agent_token::ALG {
            return Err(AuthError::BadSignature);
        }
        let kid = Some(header.kid)
            .filter(|k| !k.is_empty() && k.len() <= 128)
            .ok_or(AuthError::Malformed)?;
        let key = self.key_for(&kid).await?;
        let claims = agent_token::verify(token, &key).map_err(|e| match e {
            VerifyError::Expired => AuthError::Expired,
            VerifyError::WrongAudience => AuthError::WrongAudience,
            VerifyError::BadSignature => AuthError::BadSignature,
            VerifyError::Malformed => AuthError::Malformed,
        })?;
        if self.org_id.is_some_and(|org| claims.org != org) {
            return Err(AuthError::WrongOrg);
        }
        // The verifier of any org only routes: the org's own checks which server the token is for.
        if self.org_id.is_some()
            && let Some(resource) = &claims.resource
            && mcp.map(|p| p.trim_end_matches('/')) != Some(resource.as_str())
        {
            return Err(AuthError::WrongAudience);
        }
        let allow_blocked = mcp.is_some();
        // Paused and revoked are checked before anything else is done for the agent. A block is
        // checked last, so `Blocked` means every other check passed.
        let blocked = match self.check_request(claims.sub, claims.jti).await {
            Err(AuthError::Blocked) if allow_blocked => Some(Block::Admin),
            Err(AuthError::Removed) if allow_blocked => Some(Block::Removed),
            Err(AuthError::Suspended) if allow_blocked => Some(Block::Suspended),
            other => {
                other?;
                None
            }
        };
        Ok((
            AgentIdentity {
                agent_id: claims.sub,
                org_id: claims.org,
                session: Session {
                    jti: claims.jti,
                    said: None,
                },
            },
            claims.exp,
            blocked,
        ))
    }

    /// Verify a service account token, for any org. An agent's token is refused, and nothing here says what the account
    /// may do: the control plane does.
    pub async fn verify_service(
        &self,
        token: &str,
    ) -> Result<agent_token::ServiceClaims, AuthError> {
        let header = agent_token::header(token).map_err(|_| AuthError::Malformed)?;
        let key = self.key_for(&header.kid).await?;
        agent_token::verify_service(token, &key).map_err(|e| match e {
            VerifyError::Expired => AuthError::Expired,
            VerifyError::WrongAudience => AuthError::WrongAudience,
            VerifyError::BadSignature => AuthError::BadSignature,
            VerifyError::Malformed => AuthError::Malformed,
        })
    }

    async fn key_for(&self, kid: &str) -> Result<Arc<DecodingKey>, AuthError> {
        let (cached, stale) = {
            let now = Instant::now();
            let s = self.lock();
            (
                s.lookup(kid, now, self.settings.retain_retired),
                s.stale(now, self.settings.refresh_after),
            )
        };
        if let (Some(key), false) = (&cached, stale) {
            return Ok(key.clone());
        }
        self.refresh().await;
        let s = self.lock();
        match s.lookup(kid, Instant::now(), self.settings.retain_retired) {
            Some(key) => Ok(key),
            // The set that may hold this key could not be read.
            None if s.failed || s.fetched_at.is_none() => Err(AuthError::AccessUnavailable),
            None => Err(AuthError::UnknownKey),
        }
    }

    /// Fetch the JWKS unless a fetch was attempted within the rate-limit interval. A caller that
    /// waited behind another fetch sees its result instead of fetching again.
    pub async fn refresh(&self) {
        let _one_at_a_time = self.fetching.lock().await;
        {
            let now = Instant::now();
            let mut s = self.lock();
            let interval = match s.fetched_at {
                Some(_) => self.settings.min_refetch_interval,
                None => self.settings.min_refetch_interval.min(RETRY_WITHOUT_KEYS),
            };
            if s.last_attempt
                .is_some_and(|at| now.saturating_duration_since(at) < interval)
            {
                return;
            }
            s.last_attempt = Some(now);
        }
        match self.source.fetch().await {
            Ok(set) => {
                let mut s = self.lock();
                s.merge(set, Instant::now(), self.settings.retain_retired);
                s.failed = false;
                tracing::debug!(count = s.keys.len(), "agent-token JWKS refreshed");
            }
            Err(JwksError) => {
                {
                    let mut s = self.lock();
                    s.failed = true;
                    // Counted from the end, so the callers that waited behind a slow fetch don't each start one.
                    s.last_attempt = Some(Instant::now());
                }
                tracing::warn!("agent-token JWKS could not be fetched");
            }
        }
    }
}

#[cfg(test)]
pub mod testkit {
    //! A JWKS source the tests can switch between key sets, and a token signer.
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    pub struct StubJwks {
        pub set: Mutex<Option<Vec<Jwk>>>,
        pub fetches: AtomicUsize,
    }

    impl StubJwks {
        pub fn with(keys: Vec<Jwk>) -> Self {
            Self {
                set: Mutex::new(Some(keys)),
                fetches: AtomicUsize::new(0),
            }
        }

        /// `None` makes every fetch fail.
        pub fn replace(&self, keys: Option<Vec<Jwk>>) {
            *self.set.lock().unwrap() = keys;
        }

        pub fn fetches(&self) -> usize {
            self.fetches.load(Ordering::SeqCst)
        }
    }

    impl JwksSource for StubJwks {
        fn fetch(&self) -> BoxFuture<'_, Result<Vec<Jwk>, JwksError>> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            let r = self.set.lock().unwrap().clone().ok_or(JwksError);
            Box::pin(async move { r })
        }
    }
}

#[cfg(test)]
mod tests;
