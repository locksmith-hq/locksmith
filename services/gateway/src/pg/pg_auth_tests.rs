//! D3 task 2.4: the listener's TLS, agent-token and check-order refusals. Every refusal asserts
//! that nothing was decrypted (no material fetch, no KMS call) and nothing reached the upstream
//! leg; the one positive case shows the same harness does decrypt and hand off.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use ls_agent_token::{AUDIENCE, AgentClaims, AgentTokenSigner};
use pgwire::messages::Message;
use pgwire::messages::startup::{GssEncRequest, Password, SslRequest, Startup};
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

use super::*;
use crate::approvals::testkit::{APPROVAL, StubApprovals, limits};
use crate::approvals::{Held, Status};
use crate::audit::{EventKind, MemoryAudit, Outcome, RelayEvent};
use crate::auth::testkit::StubJwks;
use crate::auth::{AgentAuth, AgentIdentity, JwksSettings};
use crate::config::{Bindings, PgBinding, PgTls};
use crate::credential::{
    Credential, CredentialError, CredentialHold, CredentialRequest, CredentialSource,
};
use crate::decrypt::testkit::{FakeKms, FakeMaterial, seal};
use crate::decrypt::{BoxFuture, CacheSettings, Decryptor, DekCache};
use crate::egress::testkit::StubResolver;
use crate::grants::Grant;
use crate::grants::testkit::StubGrants;
use crate::internal_hosts::InternalHosts;
use crate::pg::{ClientIo, PgSession, PgUpstream};
use crate::relay::{Relay, RelayOptions};

#[path = "pg_auth_tests/sessions.rs"]
mod sessions;
#[path = "pg_auth_tests/sources.rs"]
mod sources;

use sessions::*;

const ORG: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000d1);
const AGENT: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000d2);
/// Bound as `app`, private address allowed; the agent holds a grant.
const APP: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000d3);
/// Bound as `internal` to a loopback host without `allow_private_hosts`; granted.
const INTERNAL: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000d4);
/// Bound as `nogrant`; the agent holds no grant for it.
const NOGRANT: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000d5);
/// Bound as `nowhere` to a host that does not resolve; granted.
const NOWHERE: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000d6);
/// Bound as `nomaterial`; granted, but the control plane has no material for it.
const NOMATERIAL: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000d7);
/// A canary database password.
const PASSWORD: &[u8] = b"canary-pg-Zq7/x+K2=";

fn pg(name: &str, secret_id: Uuid, host: &str, allow_private: bool) -> PgBinding {
    PgBinding {
        name: name.to_owned(),
        secret_id,
        version: 1,
        host: host.to_owned(),
        port: 5432,
        user: "app_rw".to_owned(),
        database: "app".to_owned(),
        tls: PgTls::Require,
        allow_private_hosts: allow_private,
        read_only: false,
    }
}

fn grant(secret_id: Uuid) -> Grant {
    Grant {
        grant_id: Uuid::now_v7(),
        secret_id,
        secret_public_id: None,
        secret_name: "DB".to_owned(),
        project_name: None,
        environment_name: None,
        mode: "relay".to_owned(),
        expires_at: None,
        current_version: None,
        limits: Vec::new(),
        agent_docs: 0,
        limit_grants: Vec::new(),
        scope: None,
    }
}

/// Records what reached the upstream leg and answers `AuthenticationOk`.
#[derive(Default)]
struct RecordingUpstream {
    calls: AtomicUsize,
    /// Whether the password handed over was the stored one (never the value itself).
    password_matched: Mutex<Option<bool>>,
    user: Mutex<Option<String>>,
    params: Mutex<Option<BTreeMap<String, String>>>,
    addrs: Mutex<Vec<std::net::SocketAddr>>,
    /// Keep the session open (counting bytes) until the client leaves or the listener drops it.
    hold: bool,
}

impl PgUpstream for RecordingUpstream {
    fn serve(&self, session: PgSession, mut client: Box<dyn ClientIo>) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            *self.password_matched.lock().unwrap() = Some(session.password.expose() == PASSWORD);
            *self.user.lock().unwrap() = Some(session.user.clone());
            *self.params.lock().unwrap() = Some(session.client_parameters.clone());
            *self.addrs.lock().unwrap() = session.addrs.clone();
            let _ = write_message(&mut client, &Authentication::Ok).await;
            let _ = client.flush().await;
            if self.hold {
                session.stats.add_in(7);
                session.stats.add_out(11);
                let mut buf = [0u8; 64];
                while matches!(client.read(&mut buf).await, Ok(n) if n > 0) {}
                session.stats.ended_by_client();
            }
            let _ = client.shutdown().await;
        })
    }
}

/// A listener with its own certificate, and a connector that trusts it.
async fn listen(
    relays: impl Into<PgRelays>,
    upstream: Arc<RecordingUpstream>,
    options: PgListenerOptions,
) -> (std::net::SocketAddr, TlsConnector) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let tls = tls_acceptor(
        cert.cert.pem().as_bytes(),
        cert.signing_key.serialize_pem().as_bytes(),
    )
    .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(cert.cert.der().to_vec()))
        .unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    client.alpn_protocols = vec![b"postgresql".to_vec()];
    let listener = Arc::new(PgListener::new(relays, tls, upstream, options));
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    tokio::spawn(listener.serve(tcp));
    (addr, TlsConnector::from(Arc::new(client)))
}

/// TCP, `SSLRequest`, TLS.
async fn tls(
    addr: std::net::SocketAddr,
    connector: &TlsConnector,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    send(&mut tcp, &SslRequest::new()).await;
    assert_eq!(tcp.read_u8().await.unwrap(), b'S');
    connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap()
}

/// TLS, startup for `database`, then the password. Returns every backend message.
async fn login(
    addr: std::net::SocketAddr,
    connector: &TlsConnector,
    database: &str,
    password: &str,
) -> Vec<(u8, BytesMut)> {
    let mut s = tls(addr, connector).await;
    send(&mut s, &startup(database, &[])).await;
    let (tag, body) = read_message(&mut s).await.expect("auth request");
    assert_eq!((tag, &body[..]), (b'R', &3i32.to_be_bytes()[..]));
    send(&mut s, &Password::new(password.to_owned())).await;
    read_all(&mut s).await
}

struct Harness {
    addr: std::net::SocketAddr,
    connector: TlsConnector,
    material: Arc<FakeMaterial>,
    kms: Arc<FakeKms>,
    grants: Arc<StubGrants>,
    resolver: Arc<StubResolver>,
    audit: Arc<MemoryAudit>,
    upstream: Arc<RecordingUpstream>,
    signer: AgentTokenSigner,
    approvals: Arc<StubApprovals>,
}

impl Harness {
    async fn start() -> Self {
        Self::start_with(|_| {}, Duration::from_secs(5)).await
    }

    async fn start_with(tweak: impl FnOnce(&mut StubGrants), handshake: Duration) -> Self {
        Self::start_full(
            tweak,
            handshake,
            Duration::from_secs(10),
            MemoryAudit::default(),
            false,
        )
        .await
    }

    async fn start_full(
        tweak: impl FnOnce(&mut StubGrants),
        handshake: Duration,
        watch_interval: Duration,
        audit: MemoryAudit,
        hold: bool,
    ) -> Self {
        Self::start_sourced(tweak, handshake, watch_interval, audit, hold, None).await
    }

    async fn start_sourced(
        tweak: impl FnOnce(&mut StubGrants),
        handshake: Duration,
        watch_interval: Duration,
        audit: MemoryAudit,
        hold: bool,
        source: Option<Arc<dyn CredentialSource>>,
    ) -> Self {
        let sealed = seal(ORG, APP, 1, PASSWORD);
        let dek = sealed.dek;
        let material = Arc::new(FakeMaterial {
            sealed,
            secret: APP,
            version: 1,
            fetches: AtomicUsize::new(0),
        });
        let kms = Arc::new(FakeKms {
            dek: Some(dek),
            calls: AtomicUsize::new(0),
        });
        let decryptor = Decryptor::new(
            ORG,
            material.clone(),
            kms.clone(),
            Arc::new(DekCache::new(CacheSettings::default())),
        );
        let signer = AgentTokenSigner::from_seed(zeroize::Zeroizing::new([9u8; 32])).unwrap();
        let auth = Arc::new(AgentAuth::new(
            ORG,
            Arc::new(StubJwks::with(vec![signer.jwk().clone()])),
            JwksSettings::default(),
        ));
        let mut stub = StubGrants::default();
        tweak(&mut stub);
        let grants = Arc::new(stub);
        grants.set(
            AGENT,
            vec![
                grant(APP),
                grant(INTERNAL),
                grant(NOWHERE),
                grant(NOMATERIAL),
            ],
        );
        let resolver = Arc::new(StubResolver::with(&[
            ("db.test", "127.0.0.1".parse().unwrap()),
            ("internal.test", "127.0.0.1".parse().unwrap()),
            ("private.test", "10.9.8.7".parse().unwrap()),
        ]));
        let bindings = Bindings {
            org_id: ORG,
            bindings: Vec::new(),
            aws_bindings: Vec::new(),
            gcp_bindings: Vec::new(),
            ssh_bindings: Vec::new(),
            pg: vec![
                pg("app", APP, "db.test", true),
                pg("internal", INTERNAL, "internal.test", false),
                pg("nogrant", NOGRANT, "db.test", true),
                pg("nowhere", NOWHERE, "nowhere.test", true),
                pg("nomaterial", NOMATERIAL, "db.test", true),
                PgBinding {
                    read_only: true,
                    ..pg("reports", APP, "db.test", true)
                },
            ],
            git_bindings: Vec::new(),
            mcp_upstreams: Vec::new(),
        };
        let audit = Arc::new(audit);
        let approvals = Arc::new(StubApprovals::default());
        let relay = Relay::new(
            auth,
            grants.clone(),
            bindings,
            decryptor,
            resolver.clone(),
            audit.clone(),
            RelayOptions::default(),
        )
        .with_approvals(approvals.clone())
        .with_console_links(crate::approvals::testkit::console());
        let relay = Arc::new(match source {
            Some(s) => relay
                .with_credentials(s)
                .with_internal_hosts(Arc::new(InternalHosts::parse("private.test").unwrap())),
            None => relay,
        });
        let options = PgListenerOptions {
            handshake_timeout: handshake,
            watch_interval,
            ..PgListenerOptions::default()
        };
        let upstream = Arc::new(RecordingUpstream {
            hold,
            ..RecordingUpstream::default()
        });
        let (addr, connector) = listen(relay, upstream.clone(), options).await;
        Self {
            addr,
            connector,
            material,
            kms,
            grants,
            resolver,
            audit,
            upstream,
            signer,
            approvals,
        }
    }

    fn token(&self, aud: &str, exp_in: i64) -> String {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        self.signer
            .sign(&AgentClaims {
                sub: AGENT,
                org: ORG,
                aud: aud.to_owned(),
                iat: now - 1,
                exp: now + exp_in,
                jti: None,
                resource: None,
            })
            .unwrap()
    }

    fn valid_token(&self) -> String {
        self.token(AUDIENCE, 600)
    }

    /// TCP, `SSLRequest`, TLS.
    async fn tls(&self) -> tokio_rustls::client::TlsStream<TcpStream> {
        tls(self.addr, &self.connector).await
    }

    /// TLS, startup for `database`, then the password. Returns every backend message.
    async fn login(&self, database: &str, password: &str) -> Vec<(u8, BytesMut)> {
        login(self.addr, &self.connector, database, password).await
    }

    /// Nothing was decrypted and nothing reached the upstream leg.
    fn assert_untouched(&self) {
        assert_eq!(
            self.material.fetches.load(Ordering::SeqCst),
            0,
            "material fetched"
        );
        assert_eq!(self.kms.calls.load(Ordering::SeqCst), 0, "KMS called");
        assert_eq!(
            self.upstream.calls.load(Ordering::SeqCst),
            0,
            "upstream reached"
        );
    }

    /// The ledger events once at least `n` are stored (the closing event is appended after the
    /// session ends).
    async fn wait_events(&self, n: usize) -> Vec<RelayEvent> {
        for _ in 0..200 {
            if self.audit.events().len() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        self.audit.events()
    }

    fn denied(&self) -> Vec<(Outcome, Uuid)> {
        self.audit
            .events()
            .into_iter()
            .map(|e| match e.kind {
                EventKind::DbDenied(o) => (o, e.secret_id),
                other => panic!("unexpected event {other:?}"),
            })
            .collect()
    }
}

fn startup(database: &str, extra: &[(&str, &str)]) -> Startup {
    let mut s = Startup::new();
    s.parameters
        .insert("user".to_owned(), "postgres".to_owned());
    s.parameters
        .insert("database".to_owned(), database.to_owned());
    for (k, v) in extra {
        s.parameters.insert((*k).to_owned(), (*v).to_owned());
    }
    s
}

async fn send<S: AsyncWrite + Unpin, M: Message>(s: &mut S, m: &M) {
    let mut buf = BytesMut::new();
    m.encode(&mut buf).unwrap();
    s.write_all(&buf).await.unwrap();
    s.flush().await.unwrap();
}

/// One backend message, or `None` at EOF.
async fn read_message<S: AsyncRead + Unpin>(s: &mut S) -> Option<(u8, BytesMut)> {
    let tag = s.read_u8().await.ok()?;
    let len = s.read_i32().await.ok()? as usize;
    let mut body = BytesMut::zeroed(len - 4);
    s.read_exact(&mut body).await.ok()?;
    Some((tag, body))
}

async fn read_all<S: AsyncRead + Unpin>(s: &mut S) -> Vec<(u8, BytesMut)> {
    let mut out = Vec::new();
    while let Ok(Some(m)) =
        tokio::time::timeout(Duration::from_secs(5), read_message(&mut *s)).await
    {
        out.push(m);
    }
    out
}

/// The SQLSTATE of the only message, which must be a `FATAL` `ErrorResponse`.
fn sqlstate_of(msgs: &[(u8, BytesMut)]) -> String {
    assert_eq!(msgs.len(), 1, "one message, then close");
    let (tag, body) = &msgs[0];
    assert_eq!(*tag, b'E');
    let mut b = body.clone();
    let mut fields = BTreeMap::new();
    while b.has_remaining() {
        let code = b.get_u8();
        if code == 0 {
            break;
        }
        let end = b.iter().position(|&c| c == 0).unwrap();
        let v = String::from_utf8(b.split_to(end).to_vec()).unwrap();
        b.advance(1);
        fields.insert(code, v);
    }
    assert_eq!(fields.get(&b'S').map(String::as_str), Some("FATAL"));
    fields.remove(&b'C').expect("SQLSTATE")
}

fn assert_no_token(msgs: &[(u8, BytesMut)], token: &str) {
    for (_, body) in msgs {
        let text = String::from_utf8_lossy(body);
        assert!(!text.contains(token), "the answer echoes the token");
    }
}

#[tokio::test]
async fn pg_auth_valid_session_is_decrypted_and_handed_upstream() {
    let h = Harness::start().await;
    // GSSENC first, answered `N`, then TLS as libpq does with gssencmode=prefer.
    let mut tcp = TcpStream::connect(h.addr).await.unwrap();
    send(&mut tcp, &GssEncRequest::new()).await;
    assert_eq!(tcp.read_u8().await.unwrap(), b'N');
    send(&mut tcp, &SslRequest::new()).await;
    assert_eq!(tcp.read_u8().await.unwrap(), b'S');
    let mut s = h
        .connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    send(
        &mut s,
        &startup(
            "app",
            &[
                ("application_name", "psql"),
                ("options", "-c role=postgres"),
                ("search_path", "evil"),
            ],
        ),
    )
    .await;
    let (tag, body) = read_message(&mut s).await.unwrap();
    assert_eq!((tag, &body[..]), (b'R', &3i32.to_be_bytes()[..]));
    send(&mut s, &Password::new(h.valid_token())).await;
    let msgs = read_all(&mut s).await;
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].0, b'R', "the upstream leg answered");

    assert_eq!(h.upstream.calls.load(Ordering::SeqCst), 1);
    assert_eq!(*h.upstream.password_matched.lock().unwrap(), Some(true));
    let params = h.upstream.params.lock().unwrap().clone().unwrap();
    assert_eq!(
        params,
        BTreeMap::from([("application_name".to_owned(), "psql".to_owned())]),
        "only allow-listed parameters reach the upstream leg"
    );
    assert_eq!(
        *h.upstream.addrs.lock().unwrap(),
        vec!["127.0.0.1:5432".parse().unwrap()]
    );
    assert_eq!(h.material.fetches.load(Ordering::SeqCst), 1);
    let kinds = h.wait_events(2).await;
    assert!(
        matches!(kinds[0].kind, EventKind::DbOpened)
            && matches!(kinds[1].kind, EventKind::DbClosed(_)),
        "an opened and a closed event, no refusal"
    );
}

#[tokio::test]
async fn pg_auth_plaintext_startup_is_refused() {
    let h = Harness::start().await;
    let mut tcp = TcpStream::connect(h.addr).await.unwrap();
    send(&mut tcp, &startup("app", &[])).await;
    let msgs = read_all(&mut tcp).await;
    assert_eq!(sqlstate_of(&msgs), "28000");
    // GSSENC refused, then a plaintext startup: still refused.
    let mut tcp = TcpStream::connect(h.addr).await.unwrap();
    send(&mut tcp, &GssEncRequest::new()).await;
    assert_eq!(tcp.read_u8().await.unwrap(), b'N');
    send(&mut tcp, &startup("app", &[])).await;
    assert_eq!(sqlstate_of(&read_all(&mut tcp).await), "28000");
    h.assert_untouched();
    assert_eq!(h.grants.calls(), 0, "no grant read before TLS and a token");
    assert!(h.resolver.lookups.lock().unwrap().is_empty());
    assert!(h.audit.events().is_empty());
}

#[tokio::test]
async fn pg_auth_bad_token_is_refused_28p01() {
    let h = Harness::start().await;
    let expired = h.token(AUDIENCE, -3600);
    let wrong_audience = h.token("control-plane", 600);
    let other_signer = AgentTokenSigner::from_seed(zeroize::Zeroizing::new([3u8; 32]))
        .unwrap()
        .sign(&AgentClaims {
            sub: AGENT,
            org: ORG,
            aud: AUDIENCE.to_owned(),
            iat: 0,
            exp: i64::MAX / 2,
            jti: None,
            resource: None,
        })
        .unwrap();
    for token in [
        expired,
        wrong_audience,
        other_signer,
        "not-a-token".to_owned(),
        String::new(),
    ] {
        let msgs = h.login("app", &token).await;
        assert_eq!(sqlstate_of(&msgs), "28P01");
        if !token.is_empty() {
            assert_no_token(&msgs, &token);
        }
    }
    h.assert_untouched();
    assert_eq!(h.grants.calls(), 0, "no grant read for an unverified agent");
    assert!(h.audit.events().is_empty(), "no agent to record");
}

#[tokio::test]
async fn pg_auth_unbound_database_is_refused_3d000() {
    let h = Harness::start().await;
    let token = h.valid_token();
    let msgs = h.login("not-bound", &token).await;
    assert_eq!(sqlstate_of(&msgs), "3D000");
    let text = String::from_utf8_lossy(&msgs[0].1);
    assert!(
        !text.contains("not-bound"),
        "the database name is not echoed"
    );
    h.assert_untouched();
    assert!(h.resolver.lookups.lock().unwrap().is_empty());
    assert!(h.audit.events().is_empty(), "no secret to name");
}

#[tokio::test]
async fn pg_auth_no_grant_is_refused_and_recorded() {
    let h = Harness::start().await;
    let msgs = h.login("nogrant", &h.valid_token()).await;
    assert_eq!(sqlstate_of(&msgs), "28000");
    h.assert_untouched();
    assert!(
        h.resolver.lookups.lock().unwrap().is_empty(),
        "no DNS before the grant"
    );
    assert_eq!(h.denied(), vec![(Outcome::NoGrant, NOGRANT)]);
    let ev = &h.audit.events()[0];
    assert_eq!(
        (ev.agent_id, ev.host.as_deref(), ev.port),
        (AGENT, Some("db.test"), Some(5432))
    );
}

#[tokio::test]
async fn pg_auth_unreadable_grants_fail_closed() {
    let h = Harness::start_with(|g| g.fail = true, Duration::from_secs(5)).await;
    let msgs = h.login("app", &h.valid_token()).await;
    assert_eq!(sqlstate_of(&msgs), "28000");
    h.assert_untouched();
    assert_eq!(h.denied(), vec![(Outcome::GrantsUnavailable, APP)]);
}

#[tokio::test]
async fn pg_auth_private_host_without_permission_is_refused() {
    let h = Harness::start().await;
    let msgs = h.login("internal", &h.valid_token()).await;
    assert_eq!(sqlstate_of(&msgs), "28000");
    h.assert_untouched();
    assert_eq!(h.denied(), vec![(Outcome::DeniedAddress, INTERNAL)]);
}

#[tokio::test]
async fn pg_auth_silent_client_hits_the_handshake_timeout() {
    let h = Harness::start_with(|_| {}, Duration::from_millis(200)).await;
    // Connected, nothing sent.
    let mut tcp = TcpStream::connect(h.addr).await.unwrap();
    let mut buf = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(3), tcp.read(&mut buf))
        .await
        .expect("closed by the gateway")
        .unwrap_or(0);
    assert_eq!(n, 0);
    // TLS done, startup never sent.
    let mut s = h.tls().await;
    let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf))
        .await
        .expect("closed by the gateway")
        .unwrap_or(0);
    assert_eq!(n, 0);
    h.assert_untouched();
}

#[tokio::test]
async fn pg_auth_protocol_errors_are_refused_without_upstream() {
    let h = Harness::start().await;
    // A query instead of the password message.
    let mut s = h.tls().await;
    send(&mut s, &startup("app", &[])).await;
    let _ = read_message(&mut s).await.unwrap();
    send(
        &mut s,
        &pgwire::messages::simplequery::Query::new("select 1".into()),
    )
    .await;
    assert_eq!(sqlstate_of(&read_all(&mut s).await), "08P01");
    // No user in the startup message.
    let mut s = h.tls().await;
    let mut st = Startup::new();
    st.parameters.insert("database".into(), "app".into());
    send(&mut s, &st).await;
    assert_eq!(sqlstate_of(&read_all(&mut s).await), "28000");
    // A cancel request in the clear is closed without an answer (cancel map: task 3.3).
    let mut tcp = TcpStream::connect(h.addr).await.unwrap();
    let mut cancel = BytesMut::new();
    for v in [16i32, 80877102, 1, 2] {
        cancel.extend_from_slice(&v.to_be_bytes());
    }
    tcp.write_all(&cancel).await.unwrap();
    assert!(read_all(&mut tcp).await.is_empty());
    h.assert_untouched();
}

#[tokio::test]
async fn pg_auth_unresolvable_upstream_is_refused_and_recorded() {
    let h = Harness::start().await;
    let msgs = h.login("nowhere", &h.valid_token()).await;
    assert_eq!(sqlstate_of(&msgs), "08001");
    h.assert_untouched();
    assert_eq!(h.denied(), vec![(Outcome::UpstreamUnreachable, NOWHERE)]);
}

#[tokio::test]
async fn pg_auth_decrypt_failure_is_refused_and_recorded() {
    let h = Harness::start().await;
    let msgs = h.login("nomaterial", &h.valid_token()).await;
    assert_eq!(sqlstate_of(&msgs), "08001");
    // The decrypt was tried (the last check) and failed: nothing unwrapped, nothing upstream.
    assert_eq!(h.material.fetches.load(Ordering::SeqCst), 1);
    assert_eq!(h.kms.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        h.upstream.calls.load(Ordering::SeqCst),
        0,
        "upstream reached"
    );
    assert_eq!(h.denied(), vec![(Outcome::MaterialError, NOMATERIAL)]);
}

#[tokio::test]
async fn pg_auth_newer_protocol_is_negotiated_down_to_3_0() {
    let h = Harness::start().await;
    let mut s = h.tls().await;
    let mut st = startup("app", &[("_pq_.future_option", "on")]);
    st.protocol_number_minor = 2;
    send(&mut s, &st).await;
    let (tag, mut body) = read_message(&mut s).await.unwrap();
    assert_eq!(tag, b'v', "NegotiateProtocolVersion first");
    assert_eq!(body.get_i32(), 0, "newest minor version served");
    assert_eq!(body.get_i32(), 1);
    assert_eq!(&body[..], b"_pq_.future_option\0");
    let (tag, body) = read_message(&mut s).await.unwrap();
    assert_eq!((tag, &body[..]), (b'R', &3i32.to_be_bytes()[..]));
    send(&mut s, &Password::new(h.valid_token())).await;
    let msgs = read_all(&mut s).await;
    assert_eq!(msgs.len(), 1);
    assert_eq!(
        msgs[0].0, b'R',
        "the session still reaches the upstream leg"
    );
    let params = h.upstream.params.lock().unwrap().clone().unwrap();
    assert!(params.is_empty(), "`_pq_.` options are not forwarded");
}

#[tokio::test]
async fn a_database_that_agents_only_read_starts_read_only() {
    let h = Harness::start().await;
    h.login("reports", &h.valid_token()).await;
    let params = h.upstream.params.lock().unwrap().clone().unwrap();
    assert_eq!(params["default_transaction_read_only"], "on");
}

/// The shared gateway: each connection runs in the org its agent token names, and a token that
/// names none gets nowhere.
#[tokio::test]
async fn pg_shared_gateway_serves_the_org_of_the_token() {
    use crate::credential::{CredentialSources, SourceParts};
    use crate::tenants::tests::{AGENT_A, ORG_A, ORG_B, bindings_json, shared, signer, token};
    use crate::tenants::{TenantSettings, Tenants};
    use wiremock::matchers::{header, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Notes which org was asked for which database.
    #[derive(Default)]
    struct Asked(Arc<Mutex<Vec<(Uuid, String)>>>);
    struct OrgAsked(Uuid, Arc<Mutex<Vec<(Uuid, String)>>>);
    impl CredentialSources for Asked {
        fn for_org(&self, parts: SourceParts) -> Arc<dyn CredentialSource> {
            Arc::new(OrgAsked(parts.control_plane.org_id(), self.0.clone()))
        }
    }
    impl CredentialSource for OrgAsked {
        fn get<'a>(
            &'a self,
            _: CredentialRequest<'a>,
        ) -> BoxFuture<'a, Result<Option<Credential>, CredentialError>> {
            Box::pin(async { Ok(None) })
        }
        fn database<'a>(
            &'a self,
            _: AgentIdentity,
            name: &'a str,
        ) -> BoxFuture<'a, Result<Option<PgBinding>, CredentialError>> {
            self.1.lock().unwrap().push((self.0, name.to_owned()));
            Box::pin(async { Ok(None) })
        }
    }

    // ORG_A's bindings can be read, ORG_B's cannot, and a third org is deleted.
    let deleted = Uuid::now_v7();
    let cp = MockServer::start().await;
    let org = ORG_A.to_string();
    Mock::given(path("/internal/v1/gateway/org-bindings"))
        .and(header("x-locksmith-org", ORG_B.to_string().as_str()))
        .respond_with(ResponseTemplate::new(500))
        .mount(&cp)
        .await;
    Mock::given(path("/internal/v1/gateway/org-bindings"))
        .and(header("x-locksmith-org", org.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(bindings_json(ORG_A)))
        .mount(&cp)
        .await;
    Mock::given(path("/internal/v1/agent-access"))
        .and(header("x-locksmith-org", org.as_str()))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "agents_paused": false, "revoked_jtis": [] })),
        )
        .mount(&cp)
        .await;
    let s = signer();
    let jwks = Arc::new(StubJwks::with(vec![s.jwk().clone()]));
    let asked = Asked::default();
    let seen = asked.0.clone();
    let mut shared = shared(&cp.uri(), jwks.clone());
    shared.credentials = Some(Arc::new(asked));
    let bindings = shared.control_plane.clone();
    let verifier = Arc::new(AgentAuth::any_org(jwks, JwksSettings::default()));
    let tenants = Tenants::new(shared, verifier, bindings, TenantSettings::default()).await;
    let upstream = Arc::new(RecordingUpstream::default());
    let (addr, connector) = listen(
        Arc::new(tenants),
        upstream.clone(),
        PgListenerOptions::default(),
    )
    .await;

    for (password, code) in [
        ("not a token".to_owned(), "28P01"),
        (token(&s, ORG_B, AGENT_A), "08001"),
        (token(&s, deleted, AGENT_A), "28000"),
        (token(&s, ORG_A, AGENT_A), "3D000"),
    ] {
        let msgs = login(addr, &connector, "orders", &password).await;
        assert_eq!(sqlstate_of(&msgs), code);
    }
    assert_eq!(*seen.lock().unwrap(), [(ORG_A, "orders".to_owned())]);
    assert_eq!(upstream.calls.load(Ordering::SeqCst), 0);
}
