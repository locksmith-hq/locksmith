//! The Postgres listener (D3 tasks 2.1 to 2.3).
//!
//! Per connection, under one handshake deadline:
//! 1. Before TLS: `GSSENCRequest` is answered `N`, `SSLRequest` is answered `S` and TLS is
//!    accepted (tokio-rustls, `aws-lc-rs`). A `StartupMessage` without TLS is refused with SQLSTATE
//!    `28000` and the connection closed. A `CancelRequest` (before or inside TLS, as libpq sends
//!    it) is forwarded through the cancel map (task 3.3) and closed without an answer.
//! 2. Over TLS: the `StartupMessage` (pgwire codec). The `database` parameter names the binding;
//!    `user` is required by the protocol but never routes. Only [`super::FORWARDED_PARAMETERS`]
//!    are kept for the upstream.
//! 3. `AuthenticationCleartextPassword`; the password message carries the agent token, verified
//!    with [`crate::auth::AgentAuth`]. A bad token is `28P01`.
//!    On the shared gateway it also names the org, whose relay serves the connection ([`PgRelays`]).
//! 4. Check order (design decision 4): binding (`3D000`) → relay grant (`28000`) → address guard
//!    (`28000`) → credential ([`crate::credential`]: the stored password, decrypted, unless a
//!    source makes one) → [`PgUpstream::serve`]. Nothing before the credential fetches material or
//!    calls the KMS, and nothing connects upstream before every check passed.
//!
//! Every refusal after the binding is known appends one `db.session.denied` event (policy
//! denials, an unresolvable upstream, a material or decrypt failure). A bad token or an unbound
//! database has no agent or no secret for the ledger to name, so it is logged by slug only. Errors sent
//! to the client are fixed texts: they never echo the token, the database name or a parameter.
//! Logs carry slugs and ids only.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, BufMut, BytesMut};
use pgwire::error::ErrorInfo;
use pgwire::messages::cancel::CancelRequest;
use pgwire::messages::response::ErrorResponse;
use pgwire::messages::startup::{
    Authentication, GssEncRequest, MESSAGE_TYPE_BYTE_PASSWORD_MESSAGE_FAMILY,
    NegotiateProtocolVersion, SslRequest, Startup,
};
use pgwire::messages::{DecodeContext, Message};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use zeroize::{Zeroize, Zeroizing};

use super::access::{self, Denied, Recorded};
use super::upstream::CancelMap;
use super::{FORWARDED_PARAMETERS, PgSession, PgUpstream};
use crate::approvals::Refused;
use crate::auth::AuthError;
use crate::org_app::OrgApp;
use crate::relay::Relay;
use crate::tenants::{NoApp, Tenants};

/// The server setting that starts every transaction read-only. No client may send it.
const READ_ONLY_PARAMETER: &str = "default_transaction_read_only";
/// Largest pre-authentication packet (startup, password), as Postgres's own limit.
const MAX_STARTUP_PACKET: usize = 10_000;
/// How many `GSSENCRequest`/`SSLRequest` negotiations a client may send before startup.
const MAX_NEGOTIATIONS: usize = 2;
/// The ALPN protocol libpq 17+ offers.
const ALPN_POSTGRESQL: &[u8] = b"postgresql";

/// SQLSTATEs the listener answers with (fixed; design decision 4).
pub mod sqlstate {
    /// `invalid_authorization_specification`: no TLS, no grant, address refused.
    pub const INVALID_AUTHORIZATION: &str = "28000";
    /// `invalid_password`: the agent token did not verify.
    pub const INVALID_PASSWORD: &str = "28P01";
    /// `invalid_catalog_name`: the database names no binding.
    pub const INVALID_CATALOG: &str = "3D000";
    /// `protocol_violation`.
    pub const PROTOCOL_VIOLATION: &str = "08P01";
    /// `sqlclient_unable_to_establish_sqlconnection`: upstream unresolvable, decrypt failed.
    pub const UNABLE_TO_CONNECT: &str = "08001";
    /// `feature_not_supported`: the upstream leg is not available.
    pub const NOT_SUPPORTED: &str = "0A000";
}

/// Listener timing.
#[derive(Debug, Clone, Copy)]
pub struct PgListenerOptions {
    /// From accept until the session is handed upstream (TLS, startup, token, checks, decrypt).
    pub handshake_timeout: Duration,
    /// How often an open session re-checks its grant, the org's pause and its own revocation,
    /// and token expiry, and is reported live (T8: the heartbeat, so a pause or revoke read
    /// through the 5-second access cache closes it within 10 seconds).
    pub watch_interval: Duration,
    /// Connections served at once; a further one waits in the accept backlog for a free slot.
    pub max_connections: usize,
}

/// The wait after the `failures`-th accept error in a row: 10 ms doubling, at most 1 s.
fn accept_backoff(failures: u32) -> Duration {
    let ms = 10u64.saturating_mul(1u64 << failures.saturating_sub(1).min(7));
    Duration::from_millis(ms.min(1000))
}

impl Default for PgListenerOptions {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(10),
            watch_interval: crate::agent_access::HEARTBEAT,
            max_connections: 1024,
        }
    }
}

/// The listener's TLS identity could not be loaded. Carries no key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsSetupError {
    Certificate,
    Key,
    Config,
}

impl std::fmt::Display for TlsSetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Certificate => "pg listener certificate is not a PEM certificate chain",
            Self::Key => "pg listener key is not a PEM private key",
            Self::Config => "pg listener TLS configuration was rejected",
        })
    }
}

impl std::error::Error for TlsSetupError {}

/// A TLS acceptor from a PEM chain and key (rustls with the `aws-lc-rs` provider, TLS 1.2 and 1.3).
pub fn tls_acceptor(cert_pem: &[u8], key_pem: &[u8]) -> Result<TlsAcceptor, TlsSetupError> {
    let certs = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TlsSetupError::Certificate)?;
    if certs.is_empty() {
        return Err(TlsSetupError::Certificate);
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|_| TlsSetupError::Key)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| TlsSetupError::Config)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| TlsSetupError::Config)?;
    config.alpn_protocols = vec![ALPN_POSTGRESQL.to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Why a connection ended before the upstream. `slug` is what logs and spans see.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Refusal {
    /// The peer went away or sent bytes that are not a packet; closed without an answer.
    Io,
    /// Answered with an `ErrorResponse`.
    Answer {
        code: &'static str,
        message: &'static str,
        slug: &'static str,
    },
    /// Held by the agent's limits: answered with where a person decides it.
    Held(Refused),
}

impl Refusal {
    const fn answer(code: &'static str, message: &'static str, slug: &'static str) -> Self {
        Self::Answer {
            code,
            message,
            slug,
        }
    }

    fn slug(&self) -> &'static str {
        match self {
            Self::Io => "io",
            Self::Answer { slug, .. } => slug,
            Self::Held(refused) => refused.slug,
        }
    }
}

const PLAINTEXT: Refusal = Refusal::answer(
    sqlstate::INVALID_AUTHORIZATION,
    "TLS is required (sslmode=require or verify-full)",
    "plaintext",
);
const PROTOCOL: Refusal = Refusal::answer(
    sqlstate::PROTOCOL_VIOLATION,
    "unexpected message during startup",
    "protocol",
);
const NO_USER: Refusal = Refusal::answer(
    sqlstate::INVALID_AUTHORIZATION,
    "no user name specified in startup packet",
    "no_user",
);
const BAD_TOKEN: Refusal = Refusal::answer(
    sqlstate::INVALID_PASSWORD,
    "password authentication failed: the password must be a valid agent token",
    "bad_token",
);
const UNBOUND: Refusal = Refusal::answer(
    sqlstate::INVALID_CATALOG,
    "no such database here, or your access to it has ended",
    "unbound",
);
const NOT_PERMITTED: Refusal = Refusal::answer(
    sqlstate::INVALID_AUTHORIZATION,
    "access to this database is not permitted",
    "denied",
);
const NOT_READY: Refusal = Refusal::answer(
    sqlstate::UNABLE_TO_CONNECT,
    "the gateway cannot serve this workspace right now",
    "org_unavailable",
);
const DELETED: Refusal = Refusal::answer(
    sqlstate::INVALID_AUTHORIZATION,
    "this workspace was deleted",
    "workspace_deleted",
);
const UNREACHABLE: Refusal = Refusal::answer(
    sqlstate::UNABLE_TO_CONNECT,
    "the upstream database is unavailable",
    "upstream_unreachable",
);

impl From<Denied> for Refusal {
    fn from(d: Denied) -> Self {
        match d {
            Denied::Unknown => UNBOUND,
            Denied::NoGrant | Denied::NotPermitted | Denied::GrantsUnavailable => NOT_PERMITTED,
            Denied::Unreachable => UNREACHABLE,
            Denied::Held(refused) => Self::Held(refused),
        }
    }
}

/// A token that could not be checked yet is not a bad one: `psql` would drop it and ask for another.
fn token_refused(e: AuthError) -> Refusal {
    match e {
        AuthError::AccessUnavailable => NOT_READY,
        _ => BAD_TOKEN,
    }
}

impl From<io::Error> for Refusal {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

/// Whose relay serves a connection.
pub enum PgRelays {
    /// A fixed-org gateway's one relay.
    Fixed(Arc<Relay>),
    /// The shared gateway: the relay of the org the agent token names.
    Tenants(Arc<Tenants>),
}

impl From<Arc<Relay>> for PgRelays {
    fn from(relay: Arc<Relay>) -> Self {
        Self::Fixed(relay)
    }
}

impl From<Arc<Tenants>> for PgRelays {
    fn from(tenants: Arc<Tenants>) -> Self {
        Self::Tenants(tenants)
    }
}

/// The relay of one connection. On the shared gateway it keeps the org's app, and so its timers,
/// alive until the session is over, also when the app was replaced meanwhile.
struct Serving {
    relay: Arc<Relay>,
    _app: Option<Arc<OrgApp>>,
}

impl PgRelays {
    /// The relay that serves the holder of `token`.
    async fn serving(&self, token: &str) -> Result<Serving, Refusal> {
        match self {
            Self::Fixed(relay) => Ok(Serving {
                relay: relay.clone(),
                _app: None,
            }),
            Self::Tenants(tenants) => match tenants.app_for_agent(token).await {
                Ok(app) => Ok(Serving {
                    relay: app.relay.clone(),
                    _app: Some(app),
                }),
                Err(NoApp::Token(e)) => {
                    tracing::info!(reason = e.as_str(), "pg: agent token refused");
                    Err(token_refused(e))
                }
                Err(NoApp::Deleted) => Err(DELETED),
                Err(NoApp::Unavailable) => Err(NOT_READY),
            },
        }
    }
}

/// An authorized session, its relay and its client.
struct Accepted {
    serving: Serving,
    session: PgSession,
    client: Box<dyn super::ClientIo>,
}

/// The Postgres listener. Cheap to share; one task per connection.
pub struct PgListener {
    relays: PgRelays,
    tls: TlsAcceptor,
    upstream: Arc<dyn PgUpstream>,
    options: PgListenerOptions,
    cancels: Option<Arc<CancelMap>>,
}

impl PgListener {
    pub fn new(
        relays: impl Into<PgRelays>,
        tls: TlsAcceptor,
        upstream: Arc<dyn PgUpstream>,
        options: PgListenerOptions,
    ) -> Self {
        Self {
            relays: relays.into(),
            tls,
            upstream,
            options,
            cancels: None,
        }
    }

    /// Forward `CancelRequest`s through `cancels` (without one they are closed unanswered).
    #[must_use]
    pub fn with_cancel_map(mut self, cancels: Arc<CancelMap>) -> Self {
        self.cancels = Some(cancels);
        self
    }

    /// A `CancelRequest` packet: forward it if the key is known. Never answered.
    async fn cancel(&self, mut packet: BytesMut) {
        let Some(cancels) = &self.cancels else { return };
        if let Ok(Some(c)) = CancelRequest::decode(&mut packet, &DecodeContext::default()) {
            cancels.cancel(c.pid, &c.secret_key).await;
        }
    }

    /// Accept connections, at most [`PgListenerOptions::max_connections`] at once. An accept
    /// error (a reset before accept, too many open files) is logged and the loop goes on after a
    /// backoff that grows while errors repeat; it never stops the listener.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        let slots = Arc::new(tokio::sync::Semaphore::new(
            self.options.max_connections.max(1),
        ));
        let mut failures: u32 = 0;
        loop {
            // A slot first, so a flood waits in the kernel backlog instead of spawning tasks.
            let Ok(permit) = slots.clone().acquire_owned().await else {
                return Ok(());
            };
            let (stream, peer) = match listener.accept().await {
                Ok(accepted) => {
                    failures = 0;
                    accepted
                }
                Err(e) => {
                    failures = failures.saturating_add(1);
                    let wait = accept_backoff(failures);
                    tracing::warn!(error = %e, failures, wait_ms = wait.as_millis() as u64, "pg: accept failed; retrying");
                    drop(permit);
                    tokio::time::sleep(wait).await;
                    continue;
                }
            };
            let this = self.clone();
            // The caller's address for the Agents page (a Postgres client sends no User-Agent).
            let meta = crate::client_meta::ClientMeta {
                ip: Some(peer.ip()),
                user_agent: None,
            };
            tokio::spawn(crate::client_meta::scope(meta, async move {
                this.connection(stream).await;
                drop(permit);
            }));
        }
    }

    /// One connection: handshake under the deadline, then the upstream.
    pub async fn connection(&self, stream: TcpStream) {
        let _ = stream.set_nodelay(true);
        let deadline = self.options.handshake_timeout;
        match tokio::time::timeout(deadline, self.handshake(stream)).await {
            Ok(Some(accepted)) => self.run_session(accepted).await,
            Ok(None) => {}
            Err(_) => tracing::info!(reason = "handshake_timeout", "pg: connection refused"),
        }
    }

    /// One authorized session, recorded and watched ([`Recorded`]).
    async fn run_session(&self, accepted: Accepted) {
        let Accepted {
            serving,
            mut session,
            mut client,
        } = accepted;
        let relay = &*serving.relay;
        // Kept here, not by the upstream leg: the credential's source hears that the session is over
        // only once both legs are gone.
        let _hold = session.hold.take();
        let Ok(recorded) = Recorded::open(relay, &session).await else {
            refuse(&mut client, UNREACHABLE).await;
            return;
        };
        let served = self.upstream.serve(session, client);
        let _ = recorded.run(self.options.watch_interval, served).await;
    }

    /// TLS, startup and every check. `None` when the connection was refused (and answered).
    async fn handshake(&self, mut tcp: TcpStream) -> Option<Accepted> {
        // Before TLS: negotiate, never read a startup message in the clear.
        match negotiate(&mut tcp).await {
            Ok(Negotiated::Tls) => {}
            Ok(Negotiated::Cancel(packet)) => {
                self.cancel(packet).await;
                return None;
            }
            Err(r) => {
                refuse(&mut tcp, r).await;
                return None;
            }
        }
        let mut tls = match self.tls.accept(tcp).await {
            Ok(s) => s,
            Err(_) => {
                tracing::info!(reason = "tls_handshake", "pg: connection refused");
                return None;
            }
        };
        match self.authorize(&mut tls).await {
            Ok((serving, session)) => Some(Accepted {
                serving,
                session,
                client: Box::new(tls),
            }),
            Err(r) => {
                refuse(&mut tls, r).await;
                None
            }
        }
    }

    /// Startup, token and the check order, over TLS.
    async fn authorize<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        s: &mut S,
    ) -> Result<(Serving, PgSession), Refusal> {
        let mut packet = read_untyped(s).await?;
        if CancelRequest::is_cancel_request_packet(&packet) {
            self.cancel(packet).await;
            return Err(Refusal::Io);
        }
        if request_code(&packet).is_some() {
            // A second SSLRequest or GSSENCRequest inside TLS.
            return Err(PROTOCOL);
        }
        let startup = Startup::decode(&mut packet, &DecodeContext::default())
            .ok()
            .flatten()
            .ok_or(PROTOCOL)?;
        let mut params = startup.parameters;
        let user = params.remove("user").filter(|u| !u.is_empty());
        if user.is_none() {
            return Err(NO_USER);
        }
        // Postgres's default: the database is the user name when not given.
        let database = params
            .remove("database")
            .filter(|d| !d.is_empty())
            .or(user)
            .unwrap_or_default();
        // Only protocol 3.0 is served: a newer minor or `_pq_.` options are negotiated down.
        let unsupported: Vec<String> = params
            .keys()
            .filter(|k| k.starts_with("_pq_."))
            .cloned()
            .collect();
        if startup.protocol_number_minor != 0 || !unsupported.is_empty() {
            write_message(s, &NegotiateProtocolVersion::new(0, unsupported.clone())).await?;
        }
        let client_parameters: BTreeMap<String, String> = params
            .into_iter()
            .filter(|(k, _)| FORWARDED_PARAMETERS.contains(&k.as_str()))
            .collect();

        write_message(s, &Authentication::CleartextPassword).await?;
        s.flush().await?;
        let token = read_password(s).await?;
        let serving = self.relays.serving(token.as_str()).await?;
        let relay = &*serving.relay;
        let (agent, token_exp) = match relay.auth().verify_expiring(token.as_str()).await {
            Ok(a) => a,
            Err(e) => {
                tracing::info!(reason = e.as_str(), "pg: agent token refused");
                return Err(token_refused(e));
            }
        };
        drop(token);
        let mut session =
            access::check(relay, agent, token_exp, &database, client_parameters).await?;
        if session.binding.read_only {
            // Every transaction then starts read-only, as a query of `query_database` does.
            session
                .client_parameters
                .insert(READ_ONLY_PARAMETER.to_owned(), "on".to_owned());
        }
        Ok((serving, session))
    }
}

/// The negotiation request a packet carries (`SSLRequest` or `GSSENCRequest`), if any.
fn request_code(packet: &[u8]) -> Option<i32> {
    if packet.len() != 8 {
        return None;
    }
    let code = (&packet[4..8]).get_i32();
    [
        SslRequest::BODY_MAGIC_NUMBER,
        GssEncRequest::BODY_MAGIC_NUMBER,
    ]
    .contains(&code)
    .then_some(code)
}

/// What the pre-TLS negotiation ended with.
enum Negotiated {
    /// `SSLRequest` answered `S`: accept TLS now.
    Tls,
    /// A `CancelRequest` packet sent in the clear.
    Cancel(BytesMut),
}

/// Before TLS: answer `GSSENCRequest` with `N`, accept `SSLRequest` with `S`, hand a cancel
/// request on. A startup message is refused.
async fn negotiate(tcp: &mut TcpStream) -> Result<Negotiated, Refusal> {
    for _ in 0..MAX_NEGOTIATIONS {
        let packet = read_untyped(tcp).await?;
        match request_code(&packet) {
            Some(SslRequest::BODY_MAGIC_NUMBER) => {
                tcp.write_all(b"S").await?;
                tcp.flush().await?;
                return Ok(Negotiated::Tls);
            }
            Some(_) => {
                tcp.write_all(b"N").await?;
                tcp.flush().await?;
            }
            None if CancelRequest::is_cancel_request_packet(&packet) => {
                return Ok(Negotiated::Cancel(packet));
            }
            None => return Err(PLAINTEXT),
        }
    }
    Err(PLAINTEXT)
}

/// One length-prefixed packet without a type byte (startup phase), length prefix included.
async fn read_untyped<S: AsyncRead + Unpin>(s: &mut S) -> Result<BytesMut, Refusal> {
    let len = s.read_i32().await?;
    let len = usize::try_from(len).map_err(|_| PROTOCOL)?;
    if !(8..=MAX_STARTUP_PACKET).contains(&len) {
        return Err(PROTOCOL);
    }
    let mut buf = BytesMut::with_capacity(len);
    buf.put_i32(len as i32);
    buf.resize(len, 0);
    s.read_exact(&mut buf[4..]).await?;
    Ok(buf)
}

/// The password message: the agent token. Parsed here rather than through pgwire's
/// `PasswordMessageFamily` so every buffer holding the token is zeroized.
async fn read_password<S: AsyncRead + Unpin>(s: &mut S) -> Result<Zeroizing<String>, Refusal> {
    let tag = s.read_u8().await?;
    if tag != MESSAGE_TYPE_BYTE_PASSWORD_MESSAGE_FAMILY {
        return Err(PROTOCOL);
    }
    let len = usize::try_from(s.read_i32().await?).map_err(|_| PROTOCOL)?;
    if !(5..=MAX_STARTUP_PACKET).contains(&len) {
        return Err(PROTOCOL);
    }
    let mut body = Zeroizing::new(vec![0u8; len - 4]);
    s.read_exact(&mut body).await?;
    // A C string filling the body exactly.
    let Some((&0, text)) = body.split_last() else {
        return Err(PROTOCOL);
    };
    if text.contains(&0) {
        return Err(PROTOCOL);
    }
    match std::str::from_utf8(text) {
        Ok(t) => Ok(Zeroizing::new(t.to_owned())),
        // Not text, so not a token.
        Err(_) => Err(BAD_TOKEN),
    }
}

async fn write_message<S: AsyncWrite + Unpin, M: Message>(
    s: &mut S,
    msg: &M,
) -> Result<(), Refusal> {
    let mut buf = BytesMut::new();
    msg.encode(&mut buf).map_err(|_| Refusal::Io)?;
    s.write_all(&buf).await?;
    buf.zeroize();
    Ok(())
}

/// Answer a refusal with a `FATAL` error (or nothing for I/O) and close.
async fn refuse<S: AsyncWrite + Unpin>(s: &mut S, r: Refusal) {
    tracing::info!(
        reason = r.slug(),
        "pg: connection closed before the upstream"
    );
    let answer = match r {
        Refusal::Io => None,
        Refusal::Answer { code, message, .. } => Some((code, message.to_owned())),
        Refusal::Held(refused) => Some((
            sqlstate::INVALID_AUTHORIZATION,
            refused.line("This connection", "Once approved, connect again."),
        )),
    };
    if let Some((code, message)) = answer {
        let err = ErrorResponse::from(ErrorInfo::new("FATAL".to_owned(), code.to_owned(), message));
        let _ = write_message(s, &err).await;
        let _ = s.flush().await;
    }
    let _ = s.shutdown().await;
}

/// The upstream leg until group 3 lands: every authorized session is answered `0A000` and
/// closed, and the password is dropped (zeroized) unused.
pub struct UpstreamUnavailable;

impl PgUpstream for UpstreamUnavailable {
    fn serve(
        &self,
        session: PgSession,
        mut client: Box<dyn super::ClientIo>,
    ) -> crate::decrypt::BoxFuture<'_, ()> {
        Box::pin(async move {
            drop(session);
            refuse(
                &mut client,
                Refusal::answer(
                    sqlstate::NOT_SUPPORTED,
                    "the Postgres relay upstream is not available yet",
                    "upstream_unavailable",
                ),
            )
            .await;
        })
    }
}

#[cfg(test)]
#[path = "pg_auth_tests.rs"]
mod pg_auth;

#[cfg(test)]
mod accept_tests {
    use super::*;

    #[test]
    fn accept_backoff_grows_and_is_capped() {
        assert_eq!(accept_backoff(1), Duration::from_millis(10));
        assert_eq!(accept_backoff(2), Duration::from_millis(20));
        assert_eq!(accept_backoff(4), Duration::from_millis(80));
        assert_eq!(accept_backoff(8), Duration::from_millis(1000));
        assert_eq!(accept_backoff(u32::MAX), Duration::from_millis(1000));
    }
}
