//! One shared connection to a store that speaks the Redis protocol (Upstash, ElastiCache Valkey, a
//! `valkey` container), for the services' short-lived data: the gateway's short-lived
//! credentials and the console's sessions. What is stored and how it is sealed is the caller's
//! business; this crate only connects and runs commands.
//!
//! The connection is TLS (`rediss://`), opened here with the workspace's rustls policy
//! ([`ls_http::tls_config`]: aws-lc-rs, post-quantum key exchange first, the OS trust store), or
//! with the CA bundle a provider hands out. Plain `redis://` is accepted only to a loopback
//! address (tests, a local stack). One connection per process is reused across requests; a
//! connection a frozen Lambda lost is replaced on the next call.
//!
//! Fail closed: when the store does not answer within [`OP_TIMEOUT`], or a command fails, the call
//! returns [`Unavailable`] and the caller refuses whatever it was asked to do.
//!
//! [`Mode`] picks the protocol: [`Mode::Plain`] for a single server (Upstash, a `valkey`
//! container, an ElastiCache node with cluster mode off), [`Mode::Cluster`] for a store that only
//! speaks the cluster protocol (ElastiCache Serverless, a cluster-mode cluster). Callers write the
//! same commands either way; keys a script or transaction uses together share one hash tag.

mod iam;

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub use iam::Iam;
pub use redis;
use redis::aio::{ConnectionLike, MultiplexedConnection};
use redis::cluster::ClusterClientBuilder;
use redis::cluster_async::ClusterConnection;
use redis::cluster_routing::{RoutingInfo, SingleNodeRoutingInfo};
use redis::{
    AsyncConnectionConfig, Cmd, ConnectionAddr, IntoConnectionInfo, Pipeline, RedisConnectionInfo,
    RedisFuture, RedisResult, Value,
};
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

/// Longest wait for the store per call, connecting and the one retry included; past it the call
/// fails closed.
pub const OP_TIMEOUT: Duration = Duration::from_secs(2);
/// After a failed connection, calls fail at once for this long instead of each trying again.
const RECONNECT_BACKOFF: Duration = Duration::from_secs(1);

/// The protocol the store speaks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Mode {
    /// One server; the default.
    #[default]
    Plain,
    /// The cluster protocol: slots, `MOVED` and `ASK` redirects, database 0 only.
    Cluster,
}

impl Mode {
    /// Reads a `..._CLUSTER` setting: unset, empty, `false` or `0` is [`Mode::Plain`]; `true` or
    /// `1` is [`Mode::Cluster`]; anything else is `None`.
    pub fn from_setting(value: Option<&str>) -> Option<Self> {
        match value.map(str::trim) {
            None | Some("" | "false" | "0") => Some(Self::Plain),
            Some("true" | "1") => Some(Self::Cluster),
            Some(_) => None,
        }
    }
}

/// A setting the store cannot use. Names the setting, never its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// The URL: not `redis://` or `rediss://`, plain text to a host that is not this machine, a
    /// query or fragment, a database that is not a number, or one other than 0 in cluster mode.
    Url,
    /// The CA bundle holds no certificate, or one that does not parse.
    Ca,
}

/// The store did not answer in time, refused the command or answered something unusable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unavailable;

/// Checks a store URL without connecting.
pub fn check_url(url: &str, mode: Mode) -> Result<(), Invalid> {
    Target::parse(url, mode).map(|_| ())
}

/// Checks a PEM CA bundle without connecting.
pub fn check_ca(pem: &str) -> Result<(), Invalid> {
    root_store(pem).map(|_| ())
}

/// `host:port` of a store URL, for logs (no user, password or path); empty for a bad URL.
pub fn host(url: &str) -> String {
    Target::parse(url, Mode::Plain)
        .map(|t| format!("{}:{}", t.host, t.port))
        .unwrap_or_default()
}

/// Where the store is and how to sign in. No `Debug`: it holds the password.
struct Target {
    host: String,
    port: u16,
    tls: bool,
    /// The URL's user name, empty for none.
    user: String,
    has_password: bool,
    info: RedisConnectionInfo,
}

impl Target {
    fn parse(url: &str, mode: Mode) -> Result<Self, Invalid> {
        let bad = Invalid::Url;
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
        // A cluster has database 0 only.
        if mode == Mode::Cluster && db != 0 {
            return Err(bad);
        }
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
            user: user.to_string(),
            has_password: u.password().is_some(),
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

fn root_store(pem: &str) -> Result<rustls::RootCertStore, Invalid> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;
    let mut store = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let cert = cert.map_err(|_| Invalid::Ca)?;
        store.add(cert).map_err(|_| Invalid::Ca)?;
    }
    if store.is_empty() {
        return Err(Invalid::Ca);
    }
    Ok(store)
}

/// Opens one connection to `host:port`: TCP, then TLS when `tls` is set, then the handshake.
async fn open(
    host: &str,
    port: u16,
    tls: Option<&Arc<rustls::ClientConfig>>,
    info: &RedisConnectionInfo,
    config: AsyncConnectionConfig,
) -> RedisResult<MultiplexedConnection> {
    let timed_out = || redis::RedisError::from(std::io::Error::from(std::io::ErrorKind::TimedOut));
    let tcp = tokio::time::timeout(OP_TIMEOUT, tokio::net::TcpStream::connect((host, port)))
        .await
        .map_err(|_| timed_out())??;
    let _ = tcp.set_nodelay(true);
    type Driver = Pin<Box<dyn Future<Output = ()> + Send>>;
    let (conn, driver) = match tls {
        None => {
            let (c, d) = MultiplexedConnection::new_with_config(info, tcp, config).await?;
            (c, Box::pin(d) as Driver)
        }
        Some(tls) => {
            let name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|_| {
                redis::RedisError::from(std::io::Error::from(std::io::ErrorKind::InvalidInput))
            })?;
            let stream = tokio::time::timeout(
                OP_TIMEOUT,
                tokio_rustls::TlsConnector::from(tls.clone()).connect(name, tcp),
            )
            .await
            .map_err(|_| timed_out())??;
            let (c, d) = MultiplexedConnection::new_with_config(info, stream, config).await?;
            (c, Box::pin(d) as Driver)
        }
    };
    tokio::spawn(driver);
    Ok(conn)
}

/// How a cluster's nodes are reached: TLS, and the IAM cache and user to sign tokens for.
#[derive(Clone)]
struct NodeSetup {
    tls: Option<Arc<rustls::ClientConfig>>,
    iam: Option<(Iam, String)>,
}

/// Each cluster store's [`NodeSetup`], by seed host. The cluster client opens a connection per
/// node through [`Node`]'s [`redis::cluster_async::Connect`], which has no `self` to carry it.
static NODES: std::sync::Mutex<Option<HashMap<String, NodeSetup>>> = std::sync::Mutex::new(None);

/// How to reach a cluster node: as its store's seed host is, when it is that host or in its
/// domain (a shard of the same cluster); plain text on this machine; otherwise TLS with the OS
/// trust store. Never plain text across a network.
fn node_setup(host: &str) -> RedisResult<NodeSetup> {
    let known = NODES.lock().unwrap_or_else(|e| e.into_inner());
    let domain = |h: &str| h.split_once('.').map(|(_, d)| d.to_owned());
    let found = known.as_ref().and_then(|m| {
        m.get(host).or_else(|| {
            let d = domain(host)?;
            m.iter()
                .find(|(seed, _)| domain(seed).as_deref() == Some(d.as_str()))
                .map(|(_, s)| s)
        })
    });
    if let Some(setup) = found {
        return Ok(setup.clone());
    }
    if is_loopback(host) {
        return Ok(NodeSetup {
            tls: None,
            iam: None,
        });
    }
    let tls = ls_http::tls_config()
        .map_err(|_| redis::RedisError::from(std::io::Error::other("no TLS configuration")))?;
    Ok(NodeSetup {
        tls: Some(Arc::new(tls)),
        iam: None,
    })
}

/// `info` signed in as `iam`'s user with a fresh token, when the store uses IAM.
fn with_token(
    info: &RedisConnectionInfo,
    iam: Option<&(Iam, String)>,
) -> RedisResult<RedisConnectionInfo> {
    let Some((iam, user)) = iam else {
        return Ok(info.clone());
    };
    let token = iam
        .token(user)
        .map_err(|_| redis::RedisError::from(std::io::Error::other("no AWS credentials")))?;
    Ok(info.clone().set_password(token.as_str()))
}

/// One cluster node's connection, opened with this crate's TCP and TLS.
#[derive(Clone)]
pub struct Node(MultiplexedConnection);

impl ConnectionLike for Node {
    fn req_packed_command<'a>(&'a mut self, cmd: &'a Cmd) -> RedisFuture<'a, Value> {
        self.0.req_packed_command(cmd)
    }
    fn req_packed_commands<'a>(
        &'a mut self,
        pipeline: &'a Pipeline,
        offset: usize,
        count: usize,
    ) -> RedisFuture<'a, Vec<Value>> {
        self.0.req_packed_commands(pipeline, offset, count)
    }
    fn get_db(&self) -> i64 {
        self.0.get_db()
    }
}

impl redis::cluster_async::Connect for Node {
    fn connect_with_config<'a, T>(info: T, config: AsyncConnectionConfig) -> RedisFuture<'a, Self>
    where
        T: IntoConnectionInfo + Send + 'a,
    {
        Box::pin(async move {
            let info = info.into_connection_info()?;
            let ConnectionAddr::Tcp(host, port) = info.addr() else {
                return Err(std::io::Error::from(std::io::ErrorKind::Unsupported).into());
            };
            let setup = node_setup(host)?;
            let signed_in = with_token(info.redis_settings(), setup.iam.as_ref())?;
            open(host, *port, setup.tls.as_ref(), &signed_in, config)
                .await
                .map(Node)
        })
    }
}

/// A connection to the store in either [`Mode`]. Cheap to clone; run commands on it as on any
/// redis-rs async connection.
#[derive(Clone)]
pub enum Conn {
    Plain(MultiplexedConnection),
    Cluster(ClusterConnection<Node>),
}

impl ConnectionLike for Conn {
    fn req_packed_command<'a>(&'a mut self, cmd: &'a Cmd) -> RedisFuture<'a, Value> {
        match self {
            Self::Plain(c) => c.req_packed_command(cmd),
            Self::Cluster(c) => c.req_packed_command(cmd),
        }
    }
    fn req_packed_commands<'a>(
        &'a mut self,
        pipeline: &'a Pipeline,
        offset: usize,
        count: usize,
    ) -> RedisFuture<'a, Vec<Value>> {
        match self {
            Self::Plain(c) => c.req_packed_commands(pipeline, offset, count),
            Self::Cluster(c) => c.req_packed_commands(pipeline, offset, count),
        }
    }
    fn get_db(&self) -> i64 {
        match self {
            Self::Plain(c) => c.get_db(),
            Self::Cluster(c) => c.get_db(),
        }
    }
}

impl Conn {
    /// How many keys match `pattern`, over every primary of a cluster (`SCAN` walks one node at a
    /// time). It reads the whole keyspace: for tests and diagnostics, never a request path.
    pub async fn count_matching(&mut self, pattern: &str) -> RedisResult<usize> {
        let scan = |cursor: u64| {
            let mut cmd = redis::cmd("SCAN");
            cmd.arg(cursor)
                .arg("MATCH")
                .arg(pattern)
                .arg("COUNT")
                .arg(500);
            cmd
        };
        let mut n = 0;
        match self {
            Self::Plain(c) => {
                let mut cursor = 0;
                loop {
                    let (next, keys): (u64, Vec<Value>) = scan(cursor).query_async(c).await?;
                    n += keys.len();
                    if next == 0 {
                        return Ok(n);
                    }
                    cursor = next;
                }
            }
            Self::Cluster(c) => {
                // CLUSTER SLOTS: [start, end, [host, port, ...], replicas...] per slot range.
                let ranges: Vec<Vec<Value>> =
                    redis::cmd("CLUSTER").arg("SLOTS").query_async(c).await?;
                let mut primaries: Vec<(String, u16)> = Vec::new();
                for range in &ranges {
                    let Some(Value::Array(node)) = range.get(2) else {
                        continue;
                    };
                    let (Some(host), Some(port)) = (node.first(), node.get(1)) else {
                        continue;
                    };
                    let node = (
                        redis::from_redis_value_ref::<String>(host)?,
                        redis::from_redis_value_ref::<u16>(port)?,
                    );
                    if !primaries.contains(&node) {
                        primaries.push(node);
                    }
                }
                for (host, port) in primaries {
                    let mut cursor = 0;
                    loop {
                        let at = SingleNodeRoutingInfo::ByAddress {
                            host: host.clone(),
                            port,
                        };
                        let v = c
                            .route_command(scan(cursor), RoutingInfo::SingleNode(at))
                            .await?;
                        let (next, keys): (u64, Vec<Value>) = redis::from_redis_value(v)?;
                        n += keys.len();
                        if next == 0 {
                            break;
                        }
                        cursor = next;
                    }
                }
                Ok(n)
            }
        }
    }
}

/// A process's connection to one store. Build one per process and share it.
pub struct Store {
    /// What the store is for, in log lines (`short_lived_credentials`, `console_sessions`).
    name: &'static str,
    mode: Mode,
    target: Target,
    tls: Option<Arc<rustls::ClientConfig>>,
    /// IAM authentication: the cache and the URL's user name.
    iam: Option<(Iam, String)>,
    /// The process's connection and its generation: a failed call clears the slot only while it
    /// still holds the connection that failed, never one another caller opened since.
    conn: Mutex<(u64, Option<Conn>)>,
    /// Until when calls fail at once after a failed connection ([`RECONNECT_BACKOFF`]).
    down_until: std::sync::Mutex<Option<Instant>>,
}

impl Store {
    /// Ready to connect; the first command opens the connection. `ca_pem` replaces the OS trust
    /// store for a provider that signs with its own CA. With `iam`, every connection signs in as
    /// the URL's user with an IAM token: the URL then names a user, no password, and TLS.
    pub fn new(
        name: &'static str,
        url: &str,
        ca_pem: Option<&str>,
        mode: Mode,
        iam: Option<Iam>,
    ) -> Result<Self, Invalid> {
        let target = Target::parse(url, mode)?;
        if iam.is_some() && (!target.tls || target.user.is_empty() || target.has_password) {
            return Err(Invalid::Url);
        }
        let iam = iam.map(|i| (i, target.user.clone()));
        let tls = if !target.tls {
            None
        } else if let Some(pem) = ca_pem {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|_| Invalid::Ca)?
                .with_root_certificates(root_store(pem)?)
                .with_no_client_auth();
            Some(Arc::new(config))
        } else {
            Some(Arc::new(ls_http::tls_config().map_err(|_| Invalid::Url)?))
        };
        if mode == Mode::Cluster {
            let setup = NodeSetup {
                tls: tls.clone(),
                iam: iam.clone(),
            };
            NODES
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_or_insert_with(HashMap::new)
                .insert(target.host.clone(), setup);
        }
        Ok(Self {
            name,
            mode,
            target,
            tls,
            iam,
            conn: Mutex::new((0, None)),
            down_until: std::sync::Mutex::new(None),
        })
    }

    async fn connect(&self) -> Result<Conn, Unavailable> {
        let t = &self.target;
        let info = with_token(&t.info, self.iam.as_ref()).map_err(|_| Unavailable)?;
        match self.mode {
            Mode::Plain => {
                let config = AsyncConnectionConfig::new()
                    .set_connection_timeout(Some(OP_TIMEOUT))
                    .set_response_timeout(Some(OP_TIMEOUT));
                open(&t.host, t.port, self.tls.as_ref(), &info, config)
                    .await
                    .map(Conn::Plain)
                    .map_err(|_| Unavailable)
            }
            Mode::Cluster => {
                let seed = ConnectionAddr::Tcp(t.host.clone(), t.port)
                    .into_connection_info()
                    .map_err(|_| Unavailable)?
                    .set_redis_settings(info);
                let client = ClusterClientBuilder::new([seed])
                    .connection_timeout(OP_TIMEOUT)
                    .response_timeout(OP_TIMEOUT)
                    // One redirect or reconnect at most: the caller's own deadline is OP_TIMEOUT.
                    .retries(1)
                    .build()
                    .map_err(|_| Unavailable)?;
                client
                    .get_async_generic_connection::<Node>()
                    .await
                    .map(Conn::Cluster)
                    .map_err(|_| Unavailable)
            }
        }
    }

    fn backing_off(&self) -> bool {
        let down = self.down_until.lock().unwrap_or_else(|e| e.into_inner());
        down.is_some_and(|until| Instant::now() < until)
    }

    /// The process's connection and its generation, opened if there is none. Right after a
    /// failed connection, fails at once ([`RECONNECT_BACKOFF`]), so callers queued behind it do
    /// not each wait in turn.
    pub async fn connection(&self) -> Result<(u64, Conn), Unavailable> {
        if self.backing_off() {
            return Err(Unavailable);
        }
        let mut slot = self.conn.lock().await;
        if let Some(c) = slot.1.as_ref() {
            return Ok((slot.0, c.clone()));
        }
        if self.backing_off() {
            return Err(Unavailable);
        }
        let c = match tokio::time::timeout(OP_TIMEOUT, self.connect()).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => return Err(self.connect_failed(e)),
            Err(_) => return Err(self.connect_failed(Unavailable)),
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

    fn connect_failed(&self, e: Unavailable) -> Unavailable {
        tracing::warn!(store = self.name, "redis store connection failed");
        *self.down_until.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(Instant::now() + RECONNECT_BACKOFF);
        e
    }

    /// Run `op` on the connection, within [`OP_TIMEOUT`] in all (connecting and the retry
    /// included). A connection that broke (a Lambda instance thawed after the store closed it)
    /// is replaced and `op` tried once more; any other failure is [`Unavailable`].
    pub async fn run<T, F, Fut>(&self, op: F) -> Result<T, Unavailable>
    where
        F: Fn(Conn) -> Fut,
        Fut: Future<Output = redis::RedisResult<T>>,
    {
        // The connection this call is on; 0 while it has none and is connecting.
        let used = AtomicU64::new(0);
        let attempts = async {
            for attempt in 0..2 {
                used.store(0, Ordering::SeqCst);
                let (generation, conn) = self.connection().await?;
                used.store(generation, Ordering::SeqCst);
                match op(conn).await {
                    Ok(v) => return Ok(v),
                    // Not after a command that ran out of time: none is left for another connection.
                    Err(e)
                        if attempt == 0
                            && !e.is_timeout()
                            && (e.is_io_error() || e.is_connection_dropped()) =>
                    {
                        self.forget(generation).await;
                    }
                    Err(e) => {
                        tracing::warn!(store = self.name, error.type = ?e.kind(), "redis store command failed");
                        if e.is_io_error() || e.is_connection_dropped() || e.is_timeout() {
                            self.forget(generation).await;
                        }
                        return Err(Unavailable);
                    }
                }
            }
            Err(Unavailable)
        };
        match tokio::time::timeout(OP_TIMEOUT, attempts).await {
            Ok(r) => r,
            Err(_) => {
                tracing::warn!(store = self.name, "redis store did not answer in time");
                let generation = used.load(Ordering::SeqCst);
                if let Ok(mut slot) = self.conn.try_lock() {
                    if generation == 0 && slot.1.is_none() {
                        // Time ran out while connecting, before the connection's own limit could say so.
                        self.connect_failed(Unavailable);
                    } else if generation != 0 && slot.0 == generation {
                        // The connection may be stuck mid-reply; the next call opens a new one.
                        slot.1 = None;
                    }
                }
                Err(Unavailable)
            }
        }
    }
}

/// Tests only: turns a fresh `--cluster-enabled yes` server into a one-node cluster that owns
/// every slot (as ElastiCache Serverless looks to a client) and announces itself as
/// `host:port`, the address a test reaches it at through Docker. `store` is in [`Mode::Plain`].
#[doc(hidden)]
pub async fn form_test_cluster(store: &Store, host: &str, port: u16) -> RedisResult<()> {
    let Ok((_, mut c)) = store.connection().await else {
        return Err(std::io::Error::from(std::io::ErrorKind::NotConnected).into());
    };
    let port = port.to_string();
    for (k, v) in [
        ("cluster-announce-hostname", host),
        ("cluster-preferred-endpoint-type", "hostname"),
        ("cluster-announce-port", &port),
        ("cluster-announce-tls-port", &port),
    ] {
        redis::cmd("CONFIG")
            .arg("SET")
            .arg(k)
            .arg(v)
            .query_async::<()>(&mut c)
            .await?;
    }
    redis::cmd("CLUSTER")
        .arg("ADDSLOTSRANGE")
        .arg(0)
        .arg(16383)
        .query_async::<()>(&mut c)
        .await?;
    for _ in 0..100 {
        let info: String = redis::cmd("CLUSTER")
            .arg("INFO")
            .query_async(&mut c)
            .await?;
        if info.contains("cluster_state:ok") {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_is_only_for_this_machine() {
        for ok in [
            "rediss://default:pw@store.example:6379",
            "rediss://:pw@store.example",
            "redis://127.0.0.1:6379",
            "redis://localhost:6379/2",
            "redis://[::1]:6379",
        ] {
            assert!(check_url(ok, Mode::Plain).is_ok(), "{ok}");
        }
        for bad in [
            "redis://store.example:6379",
            "redis://10.0.0.5:6379",
            "https://store.example",
            "rediss://store.example/notadb",
            "rediss://store.example?x=1",
            "not a url",
        ] {
            assert_eq!(check_url(bad, Mode::Plain), Err(Invalid::Url), "{bad}");
        }
    }

    #[test]
    fn a_cluster_has_only_database_0() {
        assert!(check_url("rediss://store.example", Mode::Cluster).is_ok());
        assert!(check_url("rediss://store.example/0", Mode::Cluster).is_ok());
        assert_eq!(
            check_url("rediss://store.example/2", Mode::Cluster),
            Err(Invalid::Url)
        );
    }

    #[test]
    fn the_cluster_setting_reads_true_or_false_only() {
        for (v, m) in [
            (None, Some(Mode::Plain)),
            (Some(""), Some(Mode::Plain)),
            (Some("false"), Some(Mode::Plain)),
            (Some("0"), Some(Mode::Plain)),
            (Some("true"), Some(Mode::Cluster)),
            (Some(" 1 "), Some(Mode::Cluster)),
            (Some("yes"), None),
        ] {
            assert_eq!(Mode::from_setting(v), m, "{v:?}");
        }
    }

    #[test]
    fn a_cluster_node_is_never_reached_in_plain_text_across_a_network() {
        assert!(node_setup("127.0.0.1").unwrap().tls.is_none());
        assert!(node_setup("node-1.store.example").unwrap().tls.is_some());
    }

    #[test]
    fn a_shard_is_reached_as_its_seed_host_is() {
        let iam = Iam::from_setting("sessions", "us-east-1");
        let url = "rediss://locksmith-api@clustercfg.sessions.abc.use1.cache.amazonaws.com";
        Store::new("test", url, None, Mode::Cluster, iam.clone()).unwrap();
        let shard = node_setup("sessions-0001-001.sessions.abc.use1.cache.amazonaws.com").unwrap();
        assert_eq!(shard.iam, iam.map(|i| (i, "locksmith-api".into())));
        assert!(node_setup("other.example.com").unwrap().iam.is_none());
    }

    #[test]
    fn iam_needs_a_user_tls_and_no_password() {
        let iam = || Iam::from_setting("sessions", "us-east-1");
        for bad in [
            "rediss://store.example",
            "rediss://user:pw@store.example",
            "redis://user@127.0.0.1",
        ] {
            assert!(
                Store::new("test", bad, None, Mode::Plain, iam()).is_err(),
                "{bad}"
            );
        }
        assert!(
            Store::new(
                "test",
                "rediss://user@store.example",
                None,
                Mode::Plain,
                iam()
            )
            .is_ok()
        );
    }

    #[test]
    fn the_log_form_of_a_url_has_no_password() {
        assert_eq!(
            host("rediss://default:pw@store.example:6380"),
            "store.example:6380"
        );
        assert_eq!(host("rediss://store.example"), "store.example:6379");
        assert_eq!(host("nope"), "");
    }

    #[test]
    fn a_ca_bundle_must_hold_a_certificate() {
        assert_eq!(check_ca("not a pem"), Err(Invalid::Ca));
        assert_eq!(check_ca(""), Err(Invalid::Ca));
    }

    #[tokio::test]
    async fn an_unreachable_store_fails_closed_and_backs_off() {
        // Nothing listens on port 1.
        for mode in [Mode::Plain, Mode::Cluster] {
            let s = Store::new("test", "redis://127.0.0.1:1", None, mode, None).unwrap();
            let ping =
                |mut c: Conn| async move { redis::cmd("PING").query_async::<String>(&mut c).await };
            assert_eq!(s.run(ping).await, Err(Unavailable), "{mode:?}");
            let started = Instant::now();
            assert_eq!(s.run(ping).await, Err(Unavailable), "{mode:?}");
            assert!(started.elapsed() < Duration::from_millis(200), "{mode:?}");
        }
    }

    /// A store on this machine that hands each connection to `answer`: given the connection's number and what the
    /// client sent, the bytes to reply, or `None` to close the connection.
    async fn fake_store(
        answer: impl Fn(usize, &str) -> Option<&'static str> + Send + Sync + 'static,
    ) -> u16 {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let answer = Arc::new(answer);
        tokio::spawn(async move {
            for n in 0..usize::MAX {
                let (mut sock, _) = listener.accept().await.unwrap();
                let answer = answer.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(len @ 1..) = sock.read(&mut buf).await {
                        let sent = String::from_utf8_lossy(&buf[..len]).into_owned();
                        // The handshake's commands (AUTH, SELECT, CLIENT SETINFO) are one reply each.
                        if !sent.contains("PING") {
                            let commands = sent.lines().filter(|l| l.starts_with('*')).count();
                            assert!(answer(n, &sent).is_some());
                            let _ = sock.write_all("+OK\r\n".repeat(commands).as_bytes()).await;
                            continue;
                        }
                        match answer(n, &sent) {
                            Some(reply) => drop(sock.write_all(reply.as_bytes()).await),
                            None => return,
                        }
                    }
                });
            }
        });
        port
    }

    async fn ping(s: &Store) -> Result<String, Unavailable> {
        s.run(|mut c| async move { redis::cmd("PING").query_async(&mut c).await })
            .await
    }

    #[tokio::test]
    async fn a_password_with_encoded_characters_is_sent_as_it_is() {
        let heard = Arc::new(std::sync::Mutex::new(String::new()));
        let h = heard.clone();
        let port = fake_store(move |_, sent| {
            h.lock().unwrap().push_str(sent);
            Some("+PONG\r\n")
        })
        .await;
        let url = format!("redis://us%65r:p%40ss%2Fword@127.0.0.1:{port}");
        let s = Store::new("test", &url, None, Mode::Plain, None).unwrap();
        assert_eq!(ping(&s).await.as_deref(), Ok("PONG"));
        let heard = heard.lock().unwrap();
        assert!(heard.contains("\r\nuser\r\n") && heard.contains("\r\np@ss/word\r\n"));
        for bad in [
            "redis://u:%4@localhost",
            "redis://u:%zz@localhost",
            "redis://%ff@localhost",
        ] {
            assert_eq!(check_url(bad, Mode::Plain), Err(Invalid::Url), "{bad}");
        }
    }

    #[tokio::test]
    async fn a_connection_the_store_closed_is_replaced_once() {
        // The first connection dies on use, as after a frozen Lambda; the second works.
        let port =
            fake_store(|n, sent| (n > 0 || !sent.contains("PING")).then_some("+PONG\r\n")).await;
        let url = format!("redis://127.0.0.1:{port}");
        let s = Store::new("test", &url, None, Mode::Plain, None).unwrap();
        assert_eq!(ping(&s).await.as_deref(), Ok("PONG"));
        assert_eq!(s.connection().await.unwrap().0, 2, "a second connection");
    }

    #[tokio::test]
    async fn a_refused_command_is_not_tried_again() {
        let asked = Arc::new(AtomicU64::new(0));
        let a = asked.clone();
        let port = fake_store(move |_, sent| {
            if sent.contains("PING") {
                a.fetch_add(1, Ordering::SeqCst);
            }
            Some("-NOPERM not allowed\r\n")
        })
        .await;
        let url = format!("redis://127.0.0.1:{port}");
        let s = Store::new("test", &url, None, Mode::Plain, None).unwrap();
        assert_eq!(ping(&s).await, Err(Unavailable));
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_store_that_never_answers_fails_closed_in_time_and_is_left_for_a_new_connection() {
        let port = fake_store(|n, _| Some(if n == 0 { "" } else { "+PONG\r\n" })).await;
        let url = format!("redis://127.0.0.1:{port}");
        let s = Store::new("test", &url, None, Mode::Plain, None).unwrap();
        let started = Instant::now();
        assert_eq!(ping(&s).await, Err(Unavailable));
        assert!(started.elapsed() < OP_TIMEOUT + Duration::from_secs(1));
        assert_eq!(ping(&s).await.as_deref(), Ok("PONG"));
    }

    #[tokio::test]
    async fn a_store_that_hangs_after_a_dropped_connection_is_not_waited_for_twice() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        // The first connection dies on use. The next is accepted and never answered, and the call's time runs out
        // before that connection's own does.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            while let Ok(len @ 1..) = first.read(&mut buf).await {
                let sent = String::from_utf8_lossy(&buf[..len]).into_owned();
                if sent.contains("PING") {
                    break;
                }
                let commands = sent.lines().filter(|l| l.starts_with('*')).count();
                let _ = first.write_all("+OK\r\n".repeat(commands).as_bytes()).await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(first);
            std::future::pending::<()>().await;
            drop(listener);
        });
        let url = format!("redis://127.0.0.1:{port}");
        let s = Store::new("test", &url, None, Mode::Plain, None).unwrap();
        assert_eq!(ping(&s).await, Err(Unavailable));
        let started = Instant::now();
        assert_eq!(ping(&s).await, Err(Unavailable));
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "refused in {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn calls_stuck_on_one_connection_do_not_count_as_a_failed_one() {
        // Only the first connection is stuck: the store itself is well.
        let port = fake_store(|n, _| Some(if n == 0 { "" } else { "+PONG\r\n" })).await;
        let url = format!("redis://127.0.0.1:{port}");
        let s = Store::new("test", &url, None, Mode::Plain, None).unwrap();
        s.connection().await.unwrap();
        // Their timers fire one after the other, and before the connection's own.
        let stuck = || s.run(|_| std::future::pending::<RedisResult<()>>());
        let (a, b) = tokio::join!(stuck(), stuck());
        assert_eq!((a, b), (Err(Unavailable), Err(Unavailable)));
        assert_eq!(ping(&s).await.as_deref(), Ok("PONG"));
    }
}
