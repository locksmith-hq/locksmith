//! A short-lived credential store every gateway instance shares: Redis, or anything that speaks
//! its protocol (Upstash, ElastiCache Valkey, a `valkey` container). The cloud gateway runs as
//! many Lambda instances with no shared memory; with this backend a credential minted on one is
//! honoured on all of them ([`crate::short_lived`]).
//!
//! What is stored, and what is not:
//! - Never a token. The relay hands this backend only the SHA-256 of a token, and the key an
//!   entry lives under is an HMAC of that hash with a key only the gateway holds
//!   ([`ENV_KEY`]), so the store's keys cannot be matched to a token even by someone who has one.
//! - Each entry is the credential's scope (ids, issue time, expiry), sealed with the same key:
//!   whoever can write to the store (its operator, a leaked password) cannot forge an entry or
//!   widen one, because an entry that fails its check resolves to nothing. An entry expires with
//!   the credential (`PX`), and the gateway re-checks the expiry it carries.
//! - Revoking an agent's MCP access deletes its entries and leaves a revocation mark until the
//!   longest credential could have expired, so an entry copied back in by someone who saw it
//!   is still refused.
//!
//! Fail closed: when the store does not answer within [`OP_TIMEOUT`], or answers something
//! unusable, nothing is issued and no credential resolves ([`StoreError::Unavailable`]).
//!
//! The connection (TLS with the workspace's rustls policy, or the CA bundle in [`ENV_CA_PEM`];
//! plain `redis://` only to a loopback address; one per process, replaced when lost) is
//! [`ls_redis::Store`], shared with the console's session store.
//!
//! Every key carries one hash tag (`{v1}`), so the store also works on a clustered service
//! (ElastiCache Serverless, Valkey cluster): all keys sit in one slot, and the scripts that touch
//! several keys stay legal. The data is small (well under 1 KB per live credential).

use hmac::{Hmac, KeyInit, Mac};
use ls_redis::redis::{self, Script};
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::short_lived::{MAX_TTL_SECS, Scope, StoreError, TokenBackend};

/// The store's address: `rediss://[user]:password@host:port[/db]` (an SSM SecureString on
/// Lambda). Unset: credentials stay in this process's memory (a single-instance gateway).
pub const ENV_URL: &str = "LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_URL";
/// The key that names and seals entries: at least 32 bytes, random, held only by the gateway
/// (an SSM SecureString). Required with [`ENV_URL`].
pub const ENV_KEY: &str = "LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_KEY";
/// Optional PEM bundle of the CAs to trust for the store, instead of the OS trust store (a
/// provider that signs with its own CA).
pub const ENV_CA_PEM: &str = "LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_CA_PEM";
/// `true` when the store speaks only the cluster protocol (ElastiCache Serverless, a cluster-mode
/// cluster); unset or `false` for one server (Upstash, Valkey, Redis).
pub const ENV_CLUSTER: &str = "LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_CLUSTER";

pub use ls_redis::OP_TIMEOUT;

/// Shortest key accepted for [`ENV_KEY`].
const MIN_KEY_BYTES: usize = 32;
/// Every key starts with this; the `{v1}` hash tag keeps them in one cluster slot.
const PREFIX: &str = "locksmith:slc:{v1}:";
/// Layout version of an entry's value.
const VALUE_VERSION: u8 = 1;
/// version, credential, agent, org, secret, issued (ms), expires (ns).
const BODY_LEN: usize = 1 + 16 * 4 + 8 + 16;
const MAC_LEN: usize = 32;
/// A revocation mark outlives the longest credential issued before it.
const REVOKED_MARK_MS: u64 = (MAX_TTL_SECS as u64 + 60) * 1000;

/// Why the store's settings were refused. Names the variable, never a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsError {
    Missing(&'static str),
    Invalid(&'static str),
}

impl std::fmt::Display for SettingsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(v) => write!(f, "{v} is required with {ENV_URL}"),
            Self::Invalid(v) => write!(f, "{v} has an invalid value"),
        }
    }
}

/// The store's settings, read from [`ENV_URL`], [`ENV_KEY`], [`ENV_CA_PEM`] and [`ENV_CLUSTER`].
/// No `Debug` or `Clone`: the URL holds the store's password.
pub struct StoreSettings {
    url: SecretString,
    key: SecretString,
    ca_pem: Option<String>,
    mode: ls_redis::Mode,
}

impl StoreSettings {
    /// `None` when [`ENV_URL`] is unset; the URL and key are checked here, so a bad setting stops
    /// the start instead of failing the first credential.
    pub fn from_lookup(
        get: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, SettingsError> {
        let Some(url) = get(ENV_URL).filter(|v| !v.trim().is_empty()) else {
            return Ok(None);
        };
        let url = SecretString::from(url.trim().to_owned());
        let mode = ls_redis::Mode::from_setting(get(ENV_CLUSTER).as_deref())
            .ok_or(SettingsError::Invalid(ENV_CLUSTER))?;
        ls_redis::check_url(url.expose_secret(), mode)
            .map_err(|_| SettingsError::Invalid(ENV_URL))?;
        let key = get(ENV_KEY)
            .filter(|v| !v.trim().is_empty())
            .ok_or(SettingsError::Missing(ENV_KEY))?;
        if key.trim() != key || key.len() < MIN_KEY_BYTES {
            return Err(SettingsError::Invalid(ENV_KEY));
        }
        let ca_pem = get(ENV_CA_PEM).filter(|v| !v.trim().is_empty());
        if let Some(pem) = &ca_pem {
            ls_redis::check_ca(pem).map_err(|_| SettingsError::Invalid(ENV_CA_PEM))?;
        }
        Ok(Some(Self {
            url,
            key: SecretString::from(key),
            ca_pem,
            mode,
        }))
    }

    /// The host the store answers on (logs only: no user, password or path).
    pub fn host(&self) -> String {
        ls_redis::host(self.url.expose_secret())
    }
}

/// The shared store. Build one per process ([`RedisTokens::new`]) and hand it to every org's
/// [`crate::short_lived::ShortLivedStore`].
pub struct RedisTokens {
    store: ls_redis::Store,
    key: Zeroizing<Vec<u8>>,
    insert: Script,
    drop_agent: Script,
}

impl RedisTokens {
    /// Ready to connect; the first operation opens the connection.
    pub fn new(settings: &StoreSettings) -> Result<Self, SettingsError> {
        let store = ls_redis::Store::new(
            "short_lived_credentials",
            settings.url.expose_secret(),
            settings.ca_pem.as_deref(),
            settings.mode,
        )
        .map_err(|e| match e {
            ls_redis::Invalid::Url => SettingsError::Invalid(ENV_URL),
            ls_redis::Invalid::Ca => SettingsError::Invalid(ENV_CA_PEM),
        })?;
        Ok(Self {
            store,
            key: Zeroizing::new(settings.key.expose_secret().as_bytes().to_vec()),
            insert: Script::new(INSERT_LUA),
            drop_agent: Script::new(DROP_LUA),
        })
    }

    fn mac(&self) -> Hmac<Sha256> {
        // HMAC takes a key of any length.
        <Hmac<Sha256> as KeyInit>::new_from_slice(&self.key)
            .unwrap_or_else(|_| unreachable!("HMAC accepts every key length"))
    }

    /// The entry's id: HMAC of the token's SHA-256, hex.
    fn entry_id(&self, hash: &[u8; 32]) -> String {
        let mut m = self.mac();
        m.update(b"locksmith.short-lived.entry.v1");
        m.update(hash);
        hex(&m.finalize().into_bytes())
    }

    fn seal(&self, id: &str, body: &[u8; BODY_LEN]) -> Vec<u8> {
        let mut m = self.mac();
        m.update(b"locksmith.short-lived.value.v1");
        m.update(id.as_bytes());
        m.update(body);
        let mut out = body.to_vec();
        out.extend_from_slice(&m.finalize().into_bytes());
        out
    }

    /// The body of a sealed value stored under `id`, if its seal holds.
    fn open(&self, id: &str, value: &[u8]) -> Option<[u8; BODY_LEN]> {
        if value.len() != BODY_LEN + MAC_LEN {
            return None;
        }
        let (body, tag) = value.split_at(BODY_LEN);
        let mut m = self.mac();
        m.update(b"locksmith.short-lived.value.v1");
        m.update(id.as_bytes());
        m.update(body);
        m.verify_slice(tag).ok()?;
        body.try_into().ok()
    }

    /// A command on the shared connection; a store that fails or does not answer in time is
    /// [`StoreError::Unavailable`].
    async fn run<T, F, Fut>(&self, op: F) -> Result<T, StoreError>
    where
        F: Fn(ls_redis::Conn) -> Fut,
        Fut: Future<Output = redis::RedisResult<T>>,
    {
        self.store
            .run(op)
            .await
            .map_err(|ls_redis::Unavailable| StoreError::Unavailable)
    }
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

fn entry_key(id: &str) -> String {
    format!("{PREFIX}c:{id}")
}

fn agent_key(agent: Uuid) -> String {
    format!("{PREFIX}a:{agent}")
}

fn revoked_key(agent: Uuid) -> String {
    format!("{PREFIX}r:{agent}")
}

fn millis(t: OffsetDateTime) -> i64 {
    i64::try_from(t.unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
}

fn encode(scope: &Scope, issued: OffsetDateTime) -> [u8; BODY_LEN] {
    let mut b = [0u8; BODY_LEN];
    b[0] = VALUE_VERSION;
    b[1..17].copy_from_slice(scope.credential_id.as_bytes());
    b[17..33].copy_from_slice(scope.agent_id.as_bytes());
    b[33..49].copy_from_slice(scope.org_id.as_bytes());
    b[49..65].copy_from_slice(scope.secret_id.as_bytes());
    b[65..73].copy_from_slice(&millis(issued).to_be_bytes());
    b[73..89].copy_from_slice(&scope.expires_at.unix_timestamp_nanos().to_be_bytes());
    b
}

/// The scope and issue time (ms) in a body; `None` for another layout.
fn decode(b: &[u8; BODY_LEN]) -> Option<(Scope, i64)> {
    if b[0] != VALUE_VERSION {
        return None;
    }
    let id = |r: std::ops::Range<usize>| Uuid::from_slice(&b[r]).ok();
    let issued = i64::from_be_bytes(b[65..73].try_into().ok()?);
    let expires = i128::from_be_bytes(b[73..89].try_into().ok()?);
    Some((
        Scope {
            credential_id: id(1..17)?,
            agent_id: id(17..33)?,
            org_id: id(33..49)?,
            secret_id: id(49..65)?,
            expires_at: OffsetDateTime::from_unix_timestamp_nanos(expires).ok()?,
        },
        issued,
    ))
}

/// KEYS: the agent's set, the entry. ARGV: now (ms), expiry (ms), limit, entry id, sealed value.
/// Returns 1 stored, 0 over the limit, -1 already expired.
const INSERT_LUA: &str = r"
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
if redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[3]) then return 0 end
local ttl = tonumber(ARGV[2]) - tonumber(ARGV[1])
if ttl <= 0 then return -1 end
redis.call('SET', KEYS[2], ARGV[5], 'PX', ttl)
redis.call('ZADD', KEYS[1], ARGV[2], ARGV[4])
if redis.call('PTTL', KEYS[1]) < ttl then redis.call('PEXPIRE', KEYS[1], ttl) end
return 1
";

/// Times `drop_agent` reads the agent's set again when new credentials keep changing it.
const DROP_TRIES: usize = 3;

/// KEYS: the agent's set, its revocation mark, then each entry (every key declared, as a cluster
/// asks). ARGV: now (ms), mark lifetime (ms), then the entry ids, in the same order. Deletes every
/// entry of the agent, marks it revoked and returns how many were live; -1 when the set is no
/// longer those ids (a credential issued in between), and nothing changed.
const DROP_LUA: &str = r"
local n = #ARGV - 2
if redis.call('ZCARD', KEYS[1]) ~= n then return -1 end
for i = 1, n do
  if not redis.call('ZSCORE', KEYS[1], ARGV[i + 2]) then return -1 end
end
local live = redis.call('ZCOUNT', KEYS[1], '(' .. ARGV[1], '+inf')
for i = 1, n do
  redis.call('DEL', KEYS[i + 2])
end
redis.call('DEL', KEYS[1])
redis.call('SET', KEYS[2], ARGV[1], 'PX', ARGV[2])
return live
";

#[async_trait::async_trait]
impl TokenBackend for RedisTokens {
    fn shared(&self) -> bool {
        true
    }

    async fn held_by(&self, agent_id: Uuid, now: OffsetDateTime) -> Result<usize, StoreError> {
        let key = agent_key(agent_id);
        let min = format!("({}", millis(now));
        self.run(|mut c| {
            let (key, min) = (key.clone(), min.clone());
            async move {
                redis::cmd("ZCOUNT")
                    .arg(key)
                    .arg(min)
                    .arg("+inf")
                    .query_async::<usize>(&mut c)
                    .await
            }
        })
        .await
    }

    async fn insert_limited(
        &self,
        hash: [u8; 32],
        scope: Scope,
        max: usize,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let id = self.entry_id(&hash);
        let value = self.seal(&id, &encode(&scope, now));
        let (agent, entry) = (agent_key(scope.agent_id), entry_key(&id));
        let (now_ms, exp_ms) = (millis(now), millis(scope.expires_at));
        let stored: i64 = self
            .run(|mut c| {
                let mut inv = self.insert.prepare_invoke();
                inv.key(&agent)
                    .key(&entry)
                    .arg(now_ms)
                    .arg(exp_ms)
                    .arg(max)
                    .arg(&id)
                    .arg(value.as_slice());
                async move { inv.invoke_async(&mut c).await }
            })
            .await?;
        match stored {
            1 => Ok(()),
            0 => Err(StoreError::TooMany),
            // Expired before it was stored: never usable, like one past its minutes.
            _ => Ok(()),
        }
    }

    async fn resolve(
        &self,
        hash: &[u8; 32],
        now: OffsetDateTime,
    ) -> Result<Option<Scope>, StoreError> {
        let id = self.entry_id(hash);
        let key = entry_key(&id);
        let value: Option<Vec<u8>> = self
            .run(|mut c| {
                let key = key.clone();
                async move { redis::cmd("GET").arg(key).query_async(&mut c).await }
            })
            .await?;
        let Some(value) = value else {
            return Ok(None);
        };
        // A forged, altered or foreign entry resolves to nothing.
        let Some((scope, issued_ms)) = self.open(&id, &value).as_ref().and_then(decode) else {
            tracing::warn!("short-lived credential store: an entry failed its check; refused");
            return Ok(None);
        };
        if scope.expires_at <= now {
            let _ = self
                .run(|mut c| {
                    let key = key.clone();
                    async move { redis::cmd("DEL").arg(key).query_async::<i64>(&mut c).await }
                })
                .await;
            return Ok(None);
        }
        let mark = revoked_key(scope.agent_id);
        let revoked_at: Option<i64> = self
            .run(|mut c| {
                let mark = mark.clone();
                async move { redis::cmd("GET").arg(mark).query_async(&mut c).await }
            })
            .await?;
        if revoked_at.is_some_and(|at| issued_ms <= at) {
            return Ok(None);
        }
        Ok(Some(scope))
    }

    async fn drop_agent(&self, agent_id: Uuid, now: OffsetDateTime) -> Result<usize, StoreError> {
        let (agent, mark) = (agent_key(agent_id), revoked_key(agent_id));
        let now_ms = millis(now);
        let live: i64 = self
            .run(|mut c| {
                let (agent, mark) = (agent.clone(), mark.clone());
                async move {
                    // Read the set, then drop exactly those entries; a credential issued in
                    // between changes the set and the script refuses, so read it again.
                    for _ in 0..DROP_TRIES {
                        let ids: Vec<String> = redis::cmd("ZRANGE")
                            .arg(&agent)
                            .arg(0)
                            .arg(-1)
                            .query_async(&mut c)
                            .await?;
                        let mut inv = self.drop_agent.prepare_invoke();
                        inv.key(&agent).key(&mark);
                        for id in &ids {
                            inv.key(entry_key(id));
                        }
                        inv.arg(now_ms).arg(REVOKED_MARK_MS);
                        for id in &ids {
                            inv.arg(id);
                        }
                        let live: i64 = inv.invoke_async(&mut c).await?;
                        if live >= 0 {
                            return Ok(live);
                        }
                    }
                    Ok(-1)
                }
            })
            .await?;
        usize::try_from(live).map_err(|_| StoreError::Unavailable)
    }

    async fn live(&self, _now: OffsetDateTime) -> Result<usize, StoreError> {
        // Entries leave the store at their expiry (`PX`): every key left is live.
        let pattern = format!("{PREFIX}c:*");
        self.run(|mut c| {
            let pattern = pattern.clone();
            async move {
                let mut cursor = 0u64;
                let mut n = 0usize;
                loop {
                    let mut scan = redis::cmd("SCAN");
                    scan.arg(cursor)
                        .arg("MATCH")
                        .arg(&pattern)
                        .arg("COUNT")
                        .arg(500);
                    // In a cluster, SCAN walks one node: the one that holds the `{v1}` slot.
                    let (next, keys): (u64, Vec<String>) = c.query_at(&pattern, &scan).await?;
                    n += keys.len();
                    if next == 0 {
                        return Ok(n);
                    }
                    cursor = next;
                }
            }
        })
        .await
    }
}

#[cfg(test)]
#[path = "short_lived_redis_tests.rs"]
mod tests;
