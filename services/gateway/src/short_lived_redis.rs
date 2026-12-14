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
//! The connection is TLS (`rediss://`), opened by the gateway itself with the workspace's rustls
//! policy ([`ls_http::tls_config`]: aws-lc-rs, post-quantum key exchange first, the OS trust
//! store), or with the CA bundle a provider hands out ([`ENV_CA_PEM`]). Plain `redis://` is
//! accepted only to a loopback address (tests, a local stack). One connection per process is
//! reused across requests; a connection a frozen Lambda lost is replaced on the next call.
//!
//! Every key carries one hash tag (`{v1}`), so the store also works on a clustered service
//! (ElastiCache Serverless, Valkey cluster): all keys sit in one slot, and the scripts that touch
//! several keys stay legal. The data is small (well under 1 KB per live credential).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use redis::aio::MultiplexedConnection;
use redis::{AsyncConnectionConfig, RedisConnectionInfo, Script};
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use url::Url;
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

/// Longest wait for the store per call, connecting and the one retry included; past it the call
/// fails closed.
pub const OP_TIMEOUT: Duration = Duration::from_secs(2);
/// After a failed connection, calls fail at once for this long instead of each trying again.
const RECONNECT_BACKOFF: Duration = Duration::from_secs(1);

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

/// The store's settings, read from [`ENV_URL`], [`ENV_KEY`] and [`ENV_CA_PEM`]. No `Debug` or
/// `Clone`: the URL holds the store's password.
pub struct StoreSettings {
    url: SecretString,
    key: SecretString,
    ca_pem: Option<String>,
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
        Target::parse(url.expose_secret())?;
        let key = get(ENV_KEY)
            .filter(|v| !v.trim().is_empty())
            .ok_or(SettingsError::Missing(ENV_KEY))?;
        if key.trim() != key || key.len() < MIN_KEY_BYTES {
            return Err(SettingsError::Invalid(ENV_KEY));
        }
        let ca_pem = get(ENV_CA_PEM).filter(|v| !v.trim().is_empty());
        if let Some(pem) = &ca_pem {
            root_store(pem)?;
        }
        Ok(Some(Self {
            url,
            key: SecretString::from(key),
            ca_pem,
        }))
    }

    /// The host the store answers on (logs only: no user, password or path).
    pub fn host(&self) -> String {
        Target::parse(self.url.expose_secret())
            .map(|t| format!("{}:{}", t.host, t.port))
            .unwrap_or_default()
    }
}

/// Where the store is and how to sign in. No `Debug`: it holds the password.
struct Target {
    host: String,
    port: u16,
    tls: bool,
    info: RedisConnectionInfo,
}

impl Target {
    fn parse(url: &str) -> Result<Self, SettingsError> {
        let bad = SettingsError::Invalid(ENV_URL);
        let u = Url::parse(url).map_err(|_| bad)?;
        let tls = match u.scheme() {
            "rediss" => true,
            "redis" => false,
            _ => return Err(bad),
        };
        let host = u.host_str().filter(|h| !h.is_empty()).ok_or(bad)?;
        let host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        // Plain text only to this machine: a store across a network is always TLS.
        if !tls && !is_loopback(&host) {
            return Err(bad);
        }
        if u.query().is_some() || u.fragment().is_some() {
            return Err(bad);
        }
        let db = match u.path().trim_start_matches('/') {
            "" => 0,
            d => d.parse::<i64>().map_err(|_| bad)?,
        };
        let mut info = RedisConnectionInfo::default().set_db(db);
        let user = percent_decode(u.username()).ok_or(bad)?;
        if !user.is_empty() {
            info = info.set_username(user.as_str());
        }
        if let Some(p) = u.password() {
            let p = percent_decode(p).ok_or(bad)?;
            info = info.set_password(p.as_str());
        }
        Ok(Self {
            host,
            port: u.port().unwrap_or(6379),
            tls,
            info,
        })
    }
}

fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn percent_decode(s: &str) -> Option<Zeroizing<String>> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len()));
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out.to_vec()).ok().map(Zeroizing::new)
}

fn root_store(pem: &str) -> Result<rustls::RootCertStore, SettingsError> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;
    let mut store = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let cert = cert.map_err(|_| SettingsError::Invalid(ENV_CA_PEM))?;
        store
            .add(cert)
            .map_err(|_| SettingsError::Invalid(ENV_CA_PEM))?;
    }
    if store.is_empty() {
        return Err(SettingsError::Invalid(ENV_CA_PEM));
    }
    Ok(store)
}

/// The shared store. Build one per process ([`RedisTokens::new`]) and hand it to every org's
/// [`crate::short_lived::ShortLivedStore`].
pub struct RedisTokens {
    target: Target,
    tls: Option<Arc<rustls::ClientConfig>>,
    key: Zeroizing<Vec<u8>>,
    /// The process's connection and its generation: a failed call clears the slot only while it
    /// still holds the connection that failed, never one another caller opened since.
    conn: Mutex<(u64, Option<MultiplexedConnection>)>,
    /// Until when calls fail at once after a failed connection ([`RECONNECT_BACKOFF`]).
    down_until: std::sync::Mutex<Option<std::time::Instant>>,
    insert: Script,
    drop_agent: Script,
}

impl RedisTokens {
    /// Ready to connect; the first operation opens the connection.
    pub fn new(settings: &StoreSettings) -> Result<Self, SettingsError> {
        let target = Target::parse(settings.url.expose_secret())?;
        let tls = if !target.tls {
            None
        } else if let Some(pem) = &settings.ca_pem {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|_| SettingsError::Invalid(ENV_CA_PEM))?
                .with_root_certificates(root_store(pem)?)
                .with_no_client_auth();
            Some(Arc::new(config))
        } else {
            Some(Arc::new(
                ls_http::tls_config().map_err(|_| SettingsError::Invalid(ENV_URL))?,
            ))
        };
        Ok(Self {
            target,
            tls,
            key: Zeroizing::new(settings.key.expose_secret().as_bytes().to_vec()),
            conn: Mutex::new((0, None)),
            down_until: std::sync::Mutex::new(None),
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

    async fn connect(&self) -> Result<MultiplexedConnection, StoreError> {
        let addr = (self.target.host.as_str(), self.target.port);
        let tcp = tokio::time::timeout(OP_TIMEOUT, tokio::net::TcpStream::connect(addr))
            .await
            .map_err(|_| StoreError::Unavailable)?
            .map_err(|_| StoreError::Unavailable)?;
        let _ = tcp.set_nodelay(true);
        let config = AsyncConnectionConfig::new()
            .set_connection_timeout(Some(OP_TIMEOUT))
            .set_response_timeout(Some(OP_TIMEOUT));
        let (conn, driver) = match &self.tls {
            None => {
                let (c, d) = MultiplexedConnection::new_with_config(&self.target.info, tcp, config)
                    .await
                    .map_err(|_| StoreError::Unavailable)?;
                (
                    c,
                    Box::pin(d) as std::pin::Pin<Box<dyn Future<Output = ()> + Send>>,
                )
            }
            Some(tls) => {
                let name = rustls::pki_types::ServerName::try_from(self.target.host.clone())
                    .map_err(|_| StoreError::Unavailable)?;
                let stream = tokio::time::timeout(
                    OP_TIMEOUT,
                    tokio_rustls::TlsConnector::from(tls.clone()).connect(name, tcp),
                )
                .await
                .map_err(|_| StoreError::Unavailable)?
                .map_err(|_| StoreError::Unavailable)?;
                let (c, d) =
                    MultiplexedConnection::new_with_config(&self.target.info, stream, config)
                        .await
                        .map_err(|_| StoreError::Unavailable)?;
                (
                    c,
                    Box::pin(d) as std::pin::Pin<Box<dyn Future<Output = ()> + Send>>,
                )
            }
        };
        tokio::spawn(driver);
        Ok(conn)
    }

    fn backing_off(&self) -> bool {
        let down = self.down_until.lock().unwrap_or_else(|e| e.into_inner());
        down.is_some_and(|until| std::time::Instant::now() < until)
    }

    /// The process's connection, opened if there is none. Right after a failed connection, fails
    /// at once ([`RECONNECT_BACKOFF`]), so callers queued behind it do not each wait in turn.
    async fn connection(&self) -> Result<(u64, MultiplexedConnection), StoreError> {
        if self.backing_off() {
            return Err(StoreError::Unavailable);
        }
        let mut slot = self.conn.lock().await;
        if let Some(c) = slot.1.as_ref() {
            return Ok((slot.0, c.clone()));
        }
        if self.backing_off() {
            return Err(StoreError::Unavailable);
        }
        let c = match tokio::time::timeout(OP_TIMEOUT, self.connect()).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => return Err(self.connect_failed(e)),
            Err(_) => return Err(self.connect_failed(StoreError::Unavailable)),
        };
        slot.0 += 1;
        slot.1 = Some(c.clone());
        Ok((slot.0, c))
    }

    /// Forget connection `generation`, if it is still the current one.
    async fn forget(&self, generation: u64) {
        let mut slot = self.conn.lock().await;
        if slot.0 == generation {
            slot.1 = None;
        }
    }

    fn connect_failed(&self, e: StoreError) -> StoreError {
        tracing::warn!("short-lived credential store: connection failed");
        *self.down_until.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(std::time::Instant::now() + RECONNECT_BACKOFF);
        e
    }

    /// Run `op` on the connection, within [`OP_TIMEOUT`] in all (connecting and the retry
    /// included). A connection that broke (a Lambda instance thawed after the store closed it)
    /// is replaced and `op` tried once more; any other failure is [`StoreError::Unavailable`].
    async fn run<T, F, Fut>(&self, op: F) -> Result<T, StoreError>
    where
        F: Fn(MultiplexedConnection) -> Fut,
        Fut: Future<Output = redis::RedisResult<T>>,
    {
        let used = std::sync::atomic::AtomicU64::new(0);
        let attempts = async {
            for attempt in 0..2 {
                let (generation, conn) = self.connection().await?;
                used.store(generation, std::sync::atomic::Ordering::SeqCst);
                match op(conn).await {
                    Ok(v) => return Ok(v),
                    Err(e) if attempt == 0 && (e.is_io_error() || e.is_connection_dropped()) => {
                        self.forget(generation).await;
                    }
                    Err(e) => {
                        tracing::warn!(kind = ?e.kind(), "short-lived credential store: command failed");
                        if e.is_io_error() || e.is_connection_dropped() || e.is_timeout() {
                            self.forget(generation).await;
                        }
                        return Err(StoreError::Unavailable);
                    }
                }
            }
            Err(StoreError::Unavailable)
        };
        match tokio::time::timeout(OP_TIMEOUT, attempts).await {
            Ok(r) => r,
            Err(_) => {
                tracing::warn!("short-lived credential store: no answer in time");
                // The connection may be stuck mid-reply; the next call opens a new one.
                let generation = used.load(std::sync::atomic::Ordering::SeqCst);
                if let Ok(mut slot) = self.conn.try_lock()
                    && generation != 0
                    && slot.0 == generation
                {
                    slot.1 = None;
                }
                Err(StoreError::Unavailable)
            }
        }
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

/// KEYS: the agent's set, its revocation mark. ARGV: now (ms), mark lifetime (ms), entry key
/// prefix. Deletes every entry of the agent, marks it revoked; returns how many were live.
const DROP_LUA: &str = r"
local live = redis.call('ZCOUNT', KEYS[1], '(' .. ARGV[1], '+inf')
for _, id in ipairs(redis.call('ZRANGE', KEYS[1], 0, -1)) do
  redis.call('DEL', ARGV[3] .. id)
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
        let entry_prefix = format!("{PREFIX}c:");
        let now_ms = millis(now);
        self.run(|mut c| {
            let mut inv = self.drop_agent.prepare_invoke();
            inv.key(&agent)
                .key(&mark)
                .arg(now_ms)
                .arg(REVOKED_MARK_MS)
                .arg(&entry_prefix);
            async move { inv.invoke_async(&mut c).await }
        })
        .await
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
                    let (next, keys): (u64, Vec<String>) = redis::cmd("SCAN")
                        .arg(cursor)
                        .arg("MATCH")
                        .arg(&pattern)
                        .arg("COUNT")
                        .arg(500)
                        .query_async(&mut c)
                        .await?;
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
