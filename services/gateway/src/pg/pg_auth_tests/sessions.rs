//! Open sessions: audited, and closed when the access ends.

use super::*;

/// TLS, startup and a valid token; returns the open stream after the upstream's `AuthenticationOk`.
pub(super) async fn open_session(
    h: &Harness,
    token: &str,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut s = h.tls().await;
    send(&mut s, &startup("app", &[])).await;
    let (tag, _) = read_message(&mut s).await.expect("auth request");
    assert_eq!(tag, b'R');
    send(&mut s, &Password::new(token.to_owned())).await;
    let (tag, body) = read_message(&mut s).await.expect("auth ok");
    assert_eq!((tag, &body[..]), (b'R', &0i32.to_be_bytes()[..]));
    s
}

pub(super) fn closed(ev: &RelayEvent) -> crate::audit::SessionClose {
    match ev.kind {
        EventKind::DbClosed(c) => c,
        other => panic!("not a closing event: {other:?}"),
    }
}

#[tokio::test]
async fn pg_audit_opened_then_closed_with_reason_duration_and_bytes() {
    let h = Harness::start_full(
        |_| {},
        Duration::from_secs(5),
        Duration::from_secs(10),
        MemoryAudit::default(),
        true,
    )
    .await;
    let mut s = open_session(&h, &h.valid_token()).await;
    let opened = h.wait_events(1).await;
    assert_eq!(
        opened.len(),
        1,
        "opened is recorded while the session is open"
    );
    assert!(matches!(opened[0].kind, EventKind::DbOpened));
    assert_eq!(opened[0].secret_id, APP);
    assert_eq!(opened[0].agent_id, AGENT);
    assert_eq!(opened[0].host.as_deref(), Some("db.test"));
    s.shutdown().await.unwrap();
    drop(s);
    let stored = {
        for _ in 0..200 {
            if h.audit.stored().len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        h.audit.stored()
    };
    assert_eq!(stored.len(), 2);
    let c = closed(&stored[1].1);
    assert_eq!(c.reason, crate::audit::CloseReason::ClientClosed);
    assert_eq!((c.bytes_in, c.bytes_out), (7, 11));
    assert_eq!(
        stored[1].1.attempt_id,
        Some(stored[0].0),
        "the closing event names the opening one"
    );
}

#[tokio::test]
async fn pg_audit_ledger_down_refuses_the_session_before_any_upstream_leg_work() {
    let h = Harness::start_full(
        |_| {},
        Duration::from_secs(5),
        Duration::from_secs(10),
        MemoryAudit {
            fail: true,
            ..MemoryAudit::default()
        },
        true,
    )
    .await;
    let msgs = h.login("app", &h.valid_token()).await;
    assert_eq!(sqlstate_of(&msgs), "08001");
    assert_eq!(
        h.upstream.calls.load(Ordering::SeqCst),
        0,
        "no upstream connect without the opened event"
    );
    assert!(h.audit.events().is_empty());
}

#[tokio::test]
async fn pg_revoke_grant_revoked_mid_session_closes_it_within_the_interval() {
    let h = Harness::start_full(
        |_| {},
        Duration::from_secs(5),
        Duration::from_millis(100),
        MemoryAudit::default(),
        true,
    )
    .await;
    let mut s = open_session(&h, &h.valid_token()).await;
    h.wait_events(1).await;
    h.grants.set(AGENT, vec![grant(NOGRANT)]);
    let started = std::time::Instant::now();
    let mut buf = [0u8; 8];
    let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
        .await
        .expect("the gateway closed the connection")
        .unwrap_or(0);
    assert_eq!(n, 0, "closed");
    assert!(started.elapsed() < Duration::from_secs(2));
    let events = h.wait_events(2).await;
    assert_eq!(
        closed(&events[1]).reason,
        crate::audit::CloseReason::Revoked
    );
}

/// The agent's grant for `app` with these limits on databases.
fn limited(databases: &str) -> Vec<Grant> {
    let mut g = grant(APP);
    g.limits = vec![limits("allow", databases, "allow")];
    vec![g]
}

#[tokio::test]
async fn pg_connection_waits_for_a_person_when_the_limits_say_so() {
    let h = Harness::start().await;
    h.grants.set(AGENT, limited("deny"));
    let msgs = h.login("app", &h.valid_token()).await;
    assert_eq!(sqlstate_of(&msgs), "28000");
    assert!(h.approvals.previews().is_empty());

    h.grants.set(AGENT, limited("approve"));
    h.approvals.answers(Held::Waiting);
    let msgs = h.login("app", &h.valid_token()).await;
    assert_eq!(sqlstate_of(&msgs), "28000");
    let told = String::from_utf8_lossy(&msgs.last().unwrap().1).into_owned();
    assert!(
        told.contains(&format!(
            "waits for a person's approval: https://console.test/#/access/approvals/{APPROVAL} . Once approved, connect again."
        )),
        "{told}"
    );
    h.assert_untouched();
    assert_eq!(
        h.denied(),
        [(Outcome::NoGrant, APP), (Outcome::Denied, APP)]
    );
    assert_eq!(
        h.approvals.previews()[0],
        serde_json::json!({
            "method": "CONNECT", "host": "db.test", "path": "/app",
            "action": {"kind": "database", "database": "app", "role": "app_rw"},
        })
    );

    h.approvals.answers(Held::Pass);
    h.login("app", &h.valid_token()).await;
    assert_eq!(h.upstream.calls.load(Ordering::SeqCst), 1);
    let opened = &h.wait_events(4).await[2];
    assert!(matches!(opened.kind, EventKind::DbOpened));
    assert_eq!(opened.approval_id.as_deref(), Some(APPROVAL));
    let asked = h.approvals.asked.lock().unwrap();
    assert!(asked.iter().all(|a| a.target_sha256.is_some()));
}

#[tokio::test]
async fn pg_session_ends_with_its_approval() {
    use crate::audit::CloseReason;
    for (grants, status, reason) in [
        // Ended or taken back, or the limits refuse databases now.
        (
            limited("approve"),
            Some(Status::Expired),
            CloseReason::Revoked,
        ),
        (
            limited("deny"),
            Some(Status::Approved),
            CloseReason::Revoked,
        ),
        // Its state can't be read, again and again.
        (limited("approve"), None, CloseReason::Error),
    ] {
        let h = Harness::start_full(
            |_| {},
            Duration::from_secs(5),
            Duration::from_millis(50),
            MemoryAudit::default(),
            true,
        )
        .await;
        h.grants.set(AGENT, limited("approve"));
        h.approvals.answers(Held::Pass);
        *h.approvals.status.lock().unwrap() = Some(Status::Approved);
        let _open = open_session(&h, &h.valid_token()).await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(h.audit.events().len(), 1, "an approved session goes on");
        h.grants.set(AGENT, grants);
        *h.approvals.status.lock().unwrap() = status;
        assert_eq!(closed(&h.wait_events(2).await[1]).reason, reason);
    }

    // Limits set while a session is open end it: nobody approved it.
    let h = Harness::start_full(
        |_| {},
        Duration::from_secs(5),
        Duration::from_millis(50),
        MemoryAudit::default(),
        true,
    )
    .await;
    let _open = open_session(&h, &h.valid_token()).await;
    h.grants.set(AGENT, limited("approve"));
    assert_eq!(
        closed(&h.wait_events(2).await[1]).reason,
        CloseReason::Revoked
    );
}

#[tokio::test]
async fn pg_revoke_expired_agent_token_closes_the_session() {
    let h = Harness::start_full(
        |_| {},
        Duration::from_secs(5),
        Duration::from_millis(100),
        MemoryAudit::default(),
        true,
    )
    .await;
    let mut s = open_session(&h, &h.token(AUDIENCE, 1)).await;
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
}
