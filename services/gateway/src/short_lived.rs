//! Short-lived scoped credentials (m1-remote-mcp task 3.3, decision H1-2): what the agent MCP
//! tool `issue_short_lived_credential` hands out.
//!
//! The credential is not the stored secret and is not derived from it. It is an opaque random
//! bearer token (`lsst_` + 256 bits, base64url) that the gateway itself accepts on
//! `POST /v1/relay`, and only there, as the agent that asked for it, for the one secret it was
//! issued for, until it expires (60 to 900 seconds, never past the grant). The gateway resolves
//! it at relay time and injects the stored value exactly as for an agent-token relay, so the
//! grant, binding, address guard, audit and redaction all still apply and the value never leaves
//! the gateway. It is the same pattern as `locksmithd`'s per-run forwarder and dummy AWS keys
//! (M7): a stand-in the relay resolves, never the real credential. Its use is a job handed to a
//! tool that must hold a bearer of its own (a subprocess, an SDK pointed at the gateway) without
//! receiving the agent's token or the stored value.
//!
//! Only the SHA-256 of a token is kept, in memory, with its scope; the token itself exists in
//! the gateway only until the tool result is serialized. An entry is destroyed at its expiry
//! (dropped on the next lookup or issue), so a token cannot outlive its minutes, and a gateway
//! restart destroys every entry. Nothing here logs or serializes a token.
//!
//! Where the entries live is a seam ([`TokenBackend`]); the default ([`InMemoryTokens`]) is this
//! process's memory, which only works when one process serves every relay. A gateway that runs
//! as several instances (Lambda, several containers, a stateless `/mcp`) would mint a token on
//! one instance that every other instance refuses, so there [`ShortLivedStore::mint`] refuses
//! ([`StoreError::NotShared`]) unless a backend shared by every instance is configured
//! ([`ShortLivedStore::with_backend`], for example [`crate::short_lived_redis`]). A shared
//! backend that cannot be reached fails closed: nothing is issued and no credential resolves
//! ([`StoreError::Unavailable`]).

use std::collections::HashMap;
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Every short-lived credential starts with this, so the relay can tell it from an agent JWT.
pub const PREFIX: &str = "lsst_";

/// Shortest and longest lifetime an agent may ask for (the tool's input schema says the same).
pub const MIN_TTL_SECS: u32 = 60;
pub const MAX_TTL_SECS: u32 = 900;

/// Live credentials one agent may hold at once (bounds the store's memory).
pub const MAX_LIVE_PER_AGENT: usize = 16;

/// Length of a token: the prefix and 32 random bytes in unpadded base64url.
const TOKEN_LEN: usize = PREFIX.len() + 43;

/// What a credential lets its bearer do. Ids and a time; never a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub credential_id: Uuid,
    pub agent_id: Uuid,
    pub org_id: Uuid,
    pub secret_id: Uuid,
    pub expires_at: OffsetDateTime,
}

/// A freshly minted credential, before it is stored. No `Debug`, `Display` or `Clone`: the token
/// is in a [`SecretString`].
pub struct Minted {
    token: SecretString,
    hash: [u8; 32],
    pub scope: Scope,
}

impl Minted {
    /// The token, for the one tool result that hands it to the agent.
    pub fn token(&self) -> &SecretString {
        &self.token
    }
}

/// Why a credential was not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// The agent already holds [`MAX_LIVE_PER_AGENT`] live credentials.
    TooMany,
    /// The OS random source failed.
    Rng,
    /// The gateway runs as several instances and no store shared by all of them is configured:
    /// a credential minted here would be refused by every other instance.
    NotShared,
    /// The shared backend did not answer (or answered something unusable). The caller refuses:
    /// nothing is issued, and a credential that cannot be looked up is not honoured.
    Unavailable,
}

/// Where live credentials are kept, keyed by the SHA-256 of the token. Implementations drop an
/// expired entry when they meet it and never hold a token itself. A backend that cannot answer
/// returns [`StoreError::Unavailable`], never a guess.
#[async_trait::async_trait]
pub trait TokenBackend: Send + Sync {
    /// Whether every gateway instance sees the same entries (a database, a shared cache). The
    /// in-memory default does not.
    fn shared(&self) -> bool;
    /// Live credentials `agent_id` holds at `now`.
    async fn held_by(&self, agent_id: Uuid, now: OffsetDateTime) -> Result<usize, StoreError>;
    /// Store `scope` under `hash` unless its agent already holds `max` live credentials.
    async fn insert_limited(
        &self,
        hash: [u8; 32],
        scope: Scope,
        max: usize,
        now: OffsetDateTime,
    ) -> Result<(), StoreError>;
    /// The scope stored under `hash`, if it is live at `now` (an expired one is destroyed).
    async fn resolve(
        &self,
        hash: &[u8; 32],
        now: OffsetDateTime,
    ) -> Result<Option<Scope>, StoreError>;
    /// Destroy every credential of `agent_id`; returns how many there were.
    async fn drop_agent(&self, agent_id: Uuid, now: OffsetDateTime) -> Result<usize, StoreError>;
    /// Live credentials at `now`.
    async fn live(&self, now: OffsetDateTime) -> Result<usize, StoreError>;
}

/// The default backend: this process's memory. Correct only for a single-instance gateway.
#[derive(Default)]
pub struct InMemoryTokens {
    live: Mutex<HashMap<[u8; 32], Scope>>,
}

impl InMemoryTokens {
    fn pruned(&self, now: OffsetDateTime) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], Scope>> {
        let mut live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        live.retain(|_, s| s.expires_at > now);
        live
    }
}

#[async_trait::async_trait]
impl TokenBackend for InMemoryTokens {
    fn shared(&self) -> bool {
        false
    }

    async fn held_by(&self, agent_id: Uuid, now: OffsetDateTime) -> Result<usize, StoreError> {
        Ok(self
            .pruned(now)
            .values()
            .filter(|s| s.agent_id == agent_id)
            .count())
    }

    async fn insert_limited(
        &self,
        hash: [u8; 32],
        scope: Scope,
        max: usize,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let mut live = self.pruned(now);
        let held = live
            .values()
            .filter(|s| s.agent_id == scope.agent_id)
            .count();
        if held >= max {
            return Err(StoreError::TooMany);
        }
        live.insert(hash, scope);
        Ok(())
    }

    async fn resolve(
        &self,
        hash: &[u8; 32],
        now: OffsetDateTime,
    ) -> Result<Option<Scope>, StoreError> {
        let mut live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        Ok(match live.get(hash) {
            Some(s) if s.expires_at > now => Some(*s),
            Some(_) => {
                live.remove(hash);
                None
            }
            None => None,
        })
    }

    async fn drop_agent(&self, agent_id: Uuid, _now: OffsetDateTime) -> Result<usize, StoreError> {
        let mut live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        let before = live.len();
        live.retain(|_, s| s.agent_id != agent_id);
        Ok(before - live.len())
    }

    async fn live(&self, now: OffsetDateTime) -> Result<usize, StoreError> {
        Ok(self.pruned(now).len())
    }
}

/// Whether this gateway surely runs as several instances that do not share memory: an AWS Lambda
/// runtime (`AWS_LAMBDA_FUNCTION_NAME` is set). A stateless `/mcp` or request-driven upkeep alone
/// does not count, since a self-hosted gateway may use either as one process, where this
/// process's memory serves every call.
pub fn multi_instance(env: impl Fn(&str) -> Option<String>) -> bool {
    env("AWS_LAMBDA_FUNCTION_NAME").is_some_and(|v| !v.trim().is_empty())
}

/// The live credentials, keyed by the SHA-256 of the token.
pub struct ShortLivedStore {
    backend: std::sync::Arc<dyn TokenBackend>,
    /// The gateway runs as several instances: refuse to mint unless the backend is shared.
    multi_instance: bool,
}

impl Default for ShortLivedStore {
    /// In memory, for a single-instance gateway.
    fn default() -> Self {
        Self {
            backend: std::sync::Arc::new(InMemoryTokens::default()),
            multi_instance: false,
        }
    }
}

fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

impl ShortLivedStore {
    /// The in-memory store for a gateway that runs as one instance, or that refuses to mint when
    /// it runs as several ([`multi_instance`]).
    pub fn for_deployment(multi_instance: bool) -> Self {
        Self {
            multi_instance,
            ..Self::default()
        }
    }

    /// Keep credentials in `backend` instead of this process's memory. One backend may serve
    /// every org's store: entries carry their org, and the relay refuses another org's.
    pub fn with_backend(mut self, backend: std::sync::Arc<dyn TokenBackend>) -> Self {
        self.backend = backend;
        self
    }

    /// Mint a credential for `agent_id` in `org_id`, scoped to `secret_id`, expiring at
    /// `expires_at`. Not usable until [`ShortLivedStore::insert`], which the caller runs only once
    /// the issue is in the ledger.
    pub async fn mint(
        &self,
        agent_id: Uuid,
        org_id: Uuid,
        secret_id: Uuid,
        expires_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<Minted, StoreError> {
        if self.multi_instance && !self.backend.shared() {
            return Err(StoreError::NotShared);
        }
        if self.backend.held_by(agent_id, now).await? >= MAX_LIVE_PER_AGENT {
            return Err(StoreError::TooMany);
        }
        let mut raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(raw.as_mut()).map_err(|_| StoreError::Rng)?;
        let mut text = Zeroizing::new(String::with_capacity(TOKEN_LEN));
        text.push_str(PREFIX);
        URL_SAFE_NO_PAD.encode_string(raw.as_ref(), &mut text);
        let hash = digest(&text);
        Ok(Minted {
            token: SecretString::from(text.as_str()),
            hash,
            scope: Scope {
                credential_id: Uuid::now_v7(),
                agent_id,
                org_id,
                secret_id,
                expires_at,
            },
        })
    }

    /// Make a minted credential usable. Re-checks the per-agent limit (another issue may have
    /// landed since the mint).
    pub async fn insert(&self, minted: &Minted, now: OffsetDateTime) -> Result<(), StoreError> {
        if self.multi_instance && !self.backend.shared() {
            return Err(StoreError::NotShared);
        }
        self.backend
            .insert_limited(minted.hash, minted.scope, MAX_LIVE_PER_AGENT, now)
            .await
    }

    /// The scope of a live credential. An expired one is destroyed and resolves to nothing, as
    /// does anything that is not a token this gateway issued. `Err` when the backend cannot be
    /// read: the caller refuses the credential (fail closed).
    pub async fn resolve(
        &self,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<Option<Scope>, StoreError> {
        if token.len() != TOKEN_LEN || !token.starts_with(PREFIX) {
            return Ok(None);
        }
        self.backend.resolve(&digest(token), now).await
    }

    /// Destroy every credential issued to `agent_id` (its MCP access was revoked, task 4.2).
    /// Returns how many were live.
    pub async fn drop_agent(&self, agent_id: Uuid) -> Result<usize, StoreError> {
        self.backend
            .drop_agent(agent_id, OffsetDateTime::now_utc())
            .await
    }

    /// Live credentials (tests and metrics).
    pub async fn live(&self, now: OffsetDateTime) -> Result<usize, StoreError> {
        self.backend.live(now).await
    }
}

/// `now + ttl_secs`, never past the grant's expiry.
pub fn expiry(
    now: OffsetDateTime,
    ttl_secs: u32,
    grant_expires: Option<OffsetDateTime>,
) -> OffsetDateTime {
    let wanted = now + Duration::seconds(i64::from(ttl_secs));
    match grant_expires {
        Some(g) if g < wanted => g,
        _ => wanted,
    }
}

/// Tests only: the in-memory store standing in for one every instance shares. `down` makes every
/// call fail; `insert_fails` only the store after the audit event.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Switchable {
    inner: InMemoryTokens,
    pub(crate) down: std::sync::atomic::AtomicBool,
    pub(crate) insert_fails: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
impl Switchable {
    fn up(&self) -> Result<(), StoreError> {
        if self.down.load(std::sync::atomic::Ordering::SeqCst) {
            Err(StoreError::Unavailable)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
#[async_trait::async_trait]
impl TokenBackend for Switchable {
    fn shared(&self) -> bool {
        true
    }
    async fn held_by(&self, a: Uuid, now: OffsetDateTime) -> Result<usize, StoreError> {
        self.up()?;
        self.inner.held_by(a, now).await
    }
    async fn insert_limited(
        &self,
        h: [u8; 32],
        s: Scope,
        max: usize,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.up()?;
        if self.insert_fails.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        self.inner.insert_limited(h, s, max, now).await
    }
    async fn resolve(
        &self,
        h: &[u8; 32],
        now: OffsetDateTime,
    ) -> Result<Option<Scope>, StoreError> {
        self.up()?;
        self.inner.resolve(h, now).await
    }
    async fn drop_agent(&self, a: Uuid, now: OffsetDateTime) -> Result<usize, StoreError> {
        self.up()?;
        self.inner.drop_agent(a, now).await
    }
    async fn live(&self, now: OffsetDateTime) -> Result<usize, StoreError> {
        self.up()?;
        self.inner.live(now).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret as _;
    use std::sync::Arc;

    const A: Uuid = Uuid::from_u128(1);
    const B: Uuid = Uuid::from_u128(2);
    const ORG: Uuid = Uuid::from_u128(3);
    const S: Uuid = Uuid::from_u128(4);

    fn now() -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    #[tokio::test]
    async fn minted_is_unusable_until_inserted_then_resolves_to_its_scope() {
        let store = ShortLivedStore::default();
        let t = now();
        let m = store
            .mint(A, ORG, S, t + Duration::minutes(5), t)
            .await
            .unwrap();
        let token = m.token().expose_secret().to_owned();
        assert!(token.starts_with(PREFIX));
        assert_eq!(token.len(), TOKEN_LEN);
        assert_eq!(
            store.resolve(&token, t).await,
            Ok(None),
            "not live before insert"
        );
        store.insert(&m, t).await.unwrap();
        assert_eq!(store.resolve(&token, t).await, Ok(Some(m.scope)));
        // Another token, a truncated one and an agent JWT resolve to nothing.
        let other = store
            .mint(A, ORG, S, t + Duration::minutes(5), t)
            .await
            .unwrap();
        assert_ne!(other.token().expose_secret(), token.as_str());
        assert_eq!(
            store.resolve(other.token().expose_secret(), t).await,
            Ok(None)
        );
        assert_eq!(store.resolve(&token[..TOKEN_LEN - 1], t).await, Ok(None));
        assert_eq!(
            store.resolve("eyJhbGciOiJFZERTQSJ9.e30.sig", t).await,
            Ok(None)
        );
    }

    #[tokio::test]
    async fn expired_credential_is_destroyed() {
        let store = ShortLivedStore::default();
        let t = now();
        let m = store
            .mint(A, ORG, S, t + Duration::seconds(60), t)
            .await
            .unwrap();
        store.insert(&m, t).await.unwrap();
        let token = m.token().expose_secret().to_owned();
        let later = t + Duration::seconds(61);
        assert_eq!(store.resolve(&token, later).await, Ok(None));
        assert_eq!(store.live(t).await, Ok(0), "the expired entry was removed");
        assert_eq!(
            store.resolve(&token, t).await,
            Ok(None),
            "destroyed, not just hidden"
        );
    }

    #[tokio::test]
    async fn per_agent_limit_counts_live_credentials_only() {
        let store = ShortLivedStore::default();
        let t = now();
        for _ in 0..MAX_LIVE_PER_AGENT {
            let m = store
                .mint(A, ORG, S, t + Duration::seconds(60), t)
                .await
                .unwrap();
            store.insert(&m, t).await.unwrap();
        }
        assert_eq!(
            store
                .mint(A, ORG, S, t + Duration::seconds(60), t)
                .await
                .err(),
            Some(StoreError::TooMany)
        );
        // Another agent is not affected; once A's expire, A may issue again.
        assert!(
            store
                .mint(B, ORG, S, t + Duration::seconds(60), t)
                .await
                .is_ok()
        );
        let later = t + Duration::seconds(61);
        assert!(
            store
                .mint(A, ORG, S, later + Duration::seconds(60), later)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn drop_agent_destroys_only_that_agents_credentials() {
        let store = ShortLivedStore::default();
        let t = now();
        let mut tokens = Vec::new();
        for agent in [A, A, B] {
            let m = store
                .mint(agent, ORG, S, t + Duration::minutes(5), t)
                .await
                .unwrap();
            store.insert(&m, t).await.unwrap();
            tokens.push((agent, m.token().expose_secret().to_owned()));
        }
        assert_eq!(store.drop_agent(A).await, Ok(2));
        assert_eq!(store.drop_agent(A).await, Ok(0));
        for (agent, token) in &tokens {
            assert_eq!(
                store.resolve(token, t).await.unwrap().is_some(),
                *agent == B
            );
        }
    }

    #[tokio::test]
    async fn multi_instance_gateway_refuses_to_mint_without_a_shared_backend() {
        let t = now();
        let store = ShortLivedStore::for_deployment(true);
        assert_eq!(
            store
                .mint(A, ORG, S, t + Duration::minutes(5), t)
                .await
                .err(),
            Some(StoreError::NotShared)
        );
        assert_eq!(store.live(t).await, Ok(0));

        let store =
            ShortLivedStore::for_deployment(true).with_backend(Arc::new(Switchable::default()));
        let m = store
            .mint(A, ORG, S, t + Duration::minutes(5), t)
            .await
            .unwrap();
        store.insert(&m, t).await.unwrap();
        assert_eq!(
            store.resolve(m.token().expose_secret(), t).await,
            Ok(Some(m.scope))
        );
    }

    #[tokio::test]
    async fn an_unreachable_shared_backend_fails_closed() {
        let t = now();
        let backend = Arc::new(Switchable::default());
        let store = ShortLivedStore::for_deployment(true).with_backend(backend.clone());
        let m = store
            .mint(A, ORG, S, t + Duration::minutes(5), t)
            .await
            .unwrap();
        store.insert(&m, t).await.unwrap();
        backend
            .down
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            store
                .mint(A, ORG, S, t + Duration::minutes(5), t)
                .await
                .err(),
            Some(StoreError::Unavailable),
            "nothing is issued while the store is down"
        );
        assert_eq!(
            store.resolve(m.token().expose_secret(), t).await,
            Err(StoreError::Unavailable),
            "a credential that cannot be looked up is not honoured"
        );
    }

    #[test]
    fn multi_instance_is_detected_from_the_deployment() {
        let none = |_: &str| None;
        assert!(!multi_instance(none));
        let lambda = |k: &str| (k == "AWS_LAMBDA_FUNCTION_NAME").then(|| "gw".to_owned());
        assert!(multi_instance(lambda));
        let blank = |_: &str| Some(" ".to_owned());
        assert!(!multi_instance(blank));
    }

    #[test]
    fn expiry_never_passes_the_grant() {
        let t = now();
        assert_eq!(expiry(t, 600, None), t + Duration::seconds(600));
        let g = t + Duration::seconds(90);
        assert_eq!(expiry(t, 600, Some(g)), g);
        assert_eq!(
            expiry(t, 60, Some(t + Duration::hours(1))),
            t + Duration::seconds(60)
        );
    }
}
