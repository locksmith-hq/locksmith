//! Logins that a credential source makes.

use super::*;

/// What the test source answers for the binding `app`.
#[derive(Clone, Copy)]
enum Makes {
    /// A login that ends after this many seconds.
    Login(i64),
    Refused,
    Unavailable,
}

/// Answers for the binding `app` only, and counts the sessions that ended.
struct TestSource {
    makes: Makes,
    asked: AtomicUsize,
    ended: Arc<AtomicUsize>,
}

impl TestSource {
    fn new(makes: Makes) -> Arc<Self> {
        Arc::new(Self {
            makes,
            asked: AtomicUsize::new(0),
            ended: Arc::default(),
        })
    }

    async fn wait_ended(&self) {
        for _ in 0..200 {
            if self.ended.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(self.ended.load(Ordering::SeqCst), 1, "told once");
    }
}

impl CredentialSource for TestSource {
    fn get<'a>(
        &'a self,
        r: CredentialRequest<'a>,
    ) -> BoxFuture<'a, Result<Option<Credential>, CredentialError>> {
        Box::pin(async move {
            self.asked.fetch_add(1, Ordering::SeqCst);
            assert_eq!(r.agent.agent_id, AGENT);
            assert!(!r.addrs.is_empty(), "the guarded addresses");
            if r.binding.name != "app" && r.binding.name != "made" {
                return Ok(None);
            }
            match self.makes {
                Makes::Login(seconds) => {
                    let ended = self.ended.clone();
                    Ok(Some(Credential {
                        user: "ls_made".to_owned(),
                        password: ls_envelope::SecretBytes::new(b"made-password".to_vec()),
                        expires_at: Some(
                            time::OffsetDateTime::now_utc().unix_timestamp() + seconds,
                        ),
                        hold: Some(CredentialHold::new(move || {
                            ended.fetch_add(1, Ordering::SeqCst);
                        })),
                    }))
                }
                Makes::Refused => Err(CredentialError::Refused),
                Makes::Unavailable => Err(CredentialError::Unavailable),
            }
        })
    }

    /// Both say that private addresses are fine, which is not theirs to say.
    fn database<'a>(
        &'a self,
        agent: AgentIdentity,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Option<PgBinding>, CredentialError>> {
        Box::pin(async move {
            assert_eq!(agent.agent_id, AGENT);
            assert_ne!(name, "app", "the org's own bindings come first");
            Ok(match name {
                "made" => Some(pg("made", APP, "private.test", true)),
                "made-internal" => Some(pg("made", APP, "internal.test", true)),
                "made-nogrant" => Some(pg("made", NOGRANT, "db.test", true)),
                "down" => return Err(CredentialError::Unavailable),
                _ => None,
            })
        })
    }
}

fn ledger_down() -> MemoryAudit {
    MemoryAudit {
        fail: true,
        ..MemoryAudit::default()
    }
}

async fn sourced(source: &Arc<TestSource>, audit: MemoryAudit) -> Harness {
    Harness::start_sourced(
        |_| {},
        Duration::from_secs(5),
        Duration::from_millis(100),
        audit,
        true,
        Some(source.clone()),
    )
    .await
}

/// A source's login is used in place of the stored secret, which is never read, and the source is
/// told when the client leaves.
#[tokio::test]
async fn pg_source_login_is_used_and_released_when_the_client_leaves() {
    let source = TestSource::new(Makes::Login(600));
    let h = sourced(&source, MemoryAudit::default()).await;
    let s = open_session(&h, &h.valid_token()).await;
    assert_eq!(h.upstream.user.lock().unwrap().as_deref(), Some("ls_made"));
    assert_eq!(*h.upstream.password_matched.lock().unwrap(), Some(false));
    assert_eq!(h.material.fetches.load(Ordering::SeqCst), 0);
    assert_eq!(h.kms.calls.load(Ordering::SeqCst), 0);
    assert_eq!(source.ended.load(Ordering::SeqCst), 0, "still in use");
    drop(s);
    source.wait_ended().await;
}

/// The session ends when the login does, though the agent token is still good.
#[tokio::test]
async fn pg_source_login_that_expires_closes_the_session() {
    let source = TestSource::new(Makes::Login(1));
    let h = sourced(&source, MemoryAudit::default()).await;
    let mut s = open_session(&h, &h.valid_token()).await;
    let mut buf = [0u8; 8];
    let n = tokio::time::timeout(Duration::from_secs(8), s.read(&mut buf))
        .await
        .expect("the gateway closed the connection")
        .unwrap_or(0);
    assert_eq!(n, 0, "closed");
    let events = h.wait_events(2).await;
    assert_eq!(
        closed(&events[1]).reason,
        crate::audit::CloseReason::Expired
    );
    source.wait_ended().await;
}

/// A login made for a session the ledger could not record is released too.
#[tokio::test]
async fn pg_source_login_is_released_when_the_session_never_starts() {
    let source = TestSource::new(Makes::Login(600));
    let h = sourced(&source, ledger_down()).await;
    let msgs = h.login("app", &h.valid_token()).await;
    assert_eq!(sqlstate_of(&msgs), "08001");
    assert_eq!(h.upstream.calls.load(Ordering::SeqCst), 0);
    source.wait_ended().await;
}

/// A refusal reads as "not permitted", a failure as "unavailable"; both are recorded, and neither
/// falls back to the stored secret.
#[tokio::test]
async fn pg_source_refusal_and_failure_are_recorded_without_the_stored_secret() {
    for (makes, code, outcome) in [
        (Makes::Refused, "28000", Outcome::Denied),
        (Makes::Unavailable, "08001", Outcome::CredentialUnavailable),
    ] {
        let source = TestSource::new(makes);
        let h = sourced(&source, MemoryAudit::default()).await;
        let msgs = h.login("app", &h.valid_token()).await;
        assert_eq!(sqlstate_of(&msgs), code);
        assert_eq!(h.denied(), [(outcome, APP)]);
        h.assert_untouched();
    }
}

/// A source is asked only after the grant and the address passed, and a binding it does not know
/// uses the stored secret.
#[tokio::test]
async fn pg_source_is_asked_last_and_leaves_other_bindings_to_the_stored_secret() {
    let source = TestSource::new(Makes::Login(600));
    let h = sourced(&source, MemoryAudit::default()).await;
    for database in ["nogrant", "internal", "nowhere"] {
        h.login(database, &h.valid_token()).await;
    }
    assert_eq!(source.asked.load(Ordering::SeqCst), 0);
    h.assert_untouched();
    let msgs = h.login("nomaterial", &h.valid_token()).await;
    assert_eq!(sqlstate_of(&msgs), "08001");
    assert_eq!(source.asked.load(Ordering::SeqCst), 1);
    assert_eq!(h.material.fetches.load(Ordering::SeqCst), 1);
}

/// A source's own database is found by name when the org has no binding of that name, and passes
/// the same grant and address checks.
#[tokio::test]
async fn pg_source_database_is_found_by_name_and_checked_as_any_other() {
    let source = TestSource::new(Makes::Login(600));
    let h = sourced(&source, MemoryAudit::default()).await;
    for (database, code) in [
        ("unknown", "3D000"),
        ("down", "08001"),
        ("made-nogrant", "28000"),
        ("made-internal", "28000"),
    ] {
        let msgs = h.login(database, &h.valid_token()).await;
        assert_eq!(sqlstate_of(&msgs), code, "{database}");
    }
    assert_eq!(
        h.denied(),
        [(Outcome::NoGrant, NOGRANT), (Outcome::DeniedAddress, APP)]
    );
    assert_eq!(source.asked.load(Ordering::SeqCst), 0);
    h.assert_untouched();

    let mut s = h.tls().await;
    send(&mut s, &startup("made", &[])).await;
    read_message(&mut s).await.expect("auth request");
    send(&mut s, &Password::new(h.valid_token())).await;
    let (tag, body) = read_message(&mut s).await.expect("signed in");
    assert_eq!((tag, &body[..]), (b'R', &0i32.to_be_bytes()[..]));
    assert_eq!(h.upstream.user.lock().unwrap().as_deref(), Some("ls_made"));
    drop(s);
    source.wait_ended().await;
}
