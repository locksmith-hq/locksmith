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

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub use redis;
use redis::aio::{ConnectionLike, MultiplexedConnection};
use redis::cluster::ClusterClientBuilder;
use redis::cluster_async::ClusterConnection;
use redis::cluster_routing::{Route, RoutingInfo, SingleNodeRoutingInfo, SlotAddr};
use redis::{
    AsyncConnectionConfig, Cmd, ConnectionAddr, FromRedisValue, IntoConnectionInfo, Pipeline,
    RedisConnectionInfo, RedisFuture, RedisResult, Value,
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

/// The TLS a cluster's seed host is reached with, by host. The cluster client opens a connection
/// per node through [`Node`]'s [`redis::cluster_async::Connect`], which has no `self` to carry it.
static NODE_TLS: std::sync::Mutex<Option<HashMap<String, Option<Arc<rustls::ClientConfig>>>>> =
    std::sync::Mutex::new(None);

/// How to reach a cluster node: as its store's seed host was, if it is one; plain text on this
/// machine; otherwise TLS with the OS trust store. Never plain text across a network.
fn node_tls(host: &str) -> RedisResult<Option<Arc<rustls::ClientConfig>>> {
    let known = NODE_TLS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(tls) = known.as_ref().and_then(|m| m.get(host)) {
        return Ok(tls.clone());
    }
    if is_loopback(host) {
        return Ok(None);
    }
    ls_http::tls_config()
        .map(|c| Some(Arc::new(c)))
        .map_err(|_| redis::RedisError::from(std::io::Error::other("no TLS configuration")))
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
            let tls = node_tls(host)?;
            open(host, *port, tls.as_ref(), info.redis_settings(), config)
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
    /// Runs `cmd` on the server that holds `key`'s slot. For a command with no key to route by,
    /// such as `SCAN` over one hash tag, which a cluster client would send to any node.
    pub async fn query_at<T: FromRedisValue>(&mut self, key: &str, cmd: &Cmd) -> RedisResult<T> {
        match self {
            Self::Plain(c) => cmd.query_async(c).await,
            Self::Cluster(c) => {
                let slot: u16 = redis::cmd("CLUSTER")
                    .arg("KEYSLOT")
                    .arg(key)
                    .query_async(c)
                    .await?;
                let route = Route::new(slot, SlotAddr::Master);
                let routing = RoutingInfo::SingleNode(SingleNodeRoutingInfo::SpecificNode(route));
                let v = c.route_command(cmd.clone(), routing).await?;
                Ok(T::from_redis_value(v)?)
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
    /// The process's connection and its generation: a failed call clears the slot only while it
    /// still holds the connection that failed, never one another caller opened since.
    conn: Mutex<(u64, Option<Conn>)>,
    /// Until when calls fail at once after a failed connection ([`RECONNECT_BACKOFF`]).
    down_until: std::sync::Mutex<Option<Instant>>,
}

impl Store {
    /// Ready to connect; the first command opens the connection. `ca_pem` replaces the OS trust
    /// store for a provider that signs with its own CA.
    pub fn new(
        name: &'static str,
        url: &str,
        ca_pem: Option<&str>,
        mode: Mode,
    ) -> Result<Self, Invalid> {
        let target = Target::parse(url, mode)?;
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
            NODE_TLS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_or_insert_with(HashMap::new)
                .insert(target.host.clone(), tls.clone());
        }
        Ok(Self {
            name,
            mode,
            target,
            tls,
            conn: Mutex::new((0, None)),
            down_until: std::sync::Mutex::new(None),
        })
    }

    async fn connect(&self) -> Result<Conn, Unavailable> {
        let t = &self.target;
        match self.mode {
            Mode::Plain => {
                let config = AsyncConnectionConfig::new()
                    .set_connection_timeout(Some(OP_TIMEOUT))
                    .set_response_timeout(Some(OP_TIMEOUT));
                open(&t.host, t.port, self.tls.as_ref(), &t.info, config)
                    .await
                    .map(Conn::Plain)
                    .map_err(|_| Unavailable)
            }
            Mode::Cluster => {
                let seed = ConnectionAddr::Tcp(t.host.clone(), t.port)
                    .into_connection_info()
                    .map_err(|_| Unavailable)?
                    .set_redis_settings(t.info.clone());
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
        let used = AtomicU64::new(0);
        let attempts = async {
            for attempt in 0..2 {
                let (generation, conn) = self.connection().await?;
                used.store(generation, Ordering::SeqCst);
                match op(conn).await {
                    Ok(v) => return Ok(v),
                    Err(e) if attempt == 0 && (e.is_io_error() || e.is_connection_dropped()) => {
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
                // The connection may be stuck mid-reply; the next call opens a new one.
                let generation = used.load(Ordering::SeqCst);
                if let Ok(mut slot) = self.conn.try_lock()
                    && generation != 0
                    && slot.0 == generation
                {
                    slot.1 = None;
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
        assert!(node_tls("127.0.0.1").unwrap().is_none());
        assert!(node_tls("node-1.store.example").unwrap().is_some());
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
            let s = Store::new("test", "redis://127.0.0.1:1", None, mode).unwrap();
            let ping =
                |mut c: Conn| async move { redis::cmd("PING").query_async::<String>(&mut c).await };
            assert_eq!(s.run(ping).await, Err(Unavailable), "{mode:?}");
            let started = Instant::now();
            assert_eq!(s.run(ping).await, Err(Unavailable), "{mode:?}");
            assert!(started.elapsed() < Duration::from_millis(200), "{mode:?}");
        }
    }
}
