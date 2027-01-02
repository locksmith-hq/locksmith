//! The credential never comes back to the agent, and large pushes are streamed.

use super::*;

// ---------------------------------------------------------------------------------------------
// D1 task 3: redaction (headers, text error bodies) and the ledger events.
// ---------------------------------------------------------------------------------------------

/// The oracle: every form `ls-redact` knows of the PAT and of its `Basic` header.
pub(super) fn assert_no_secret(what: &str, bytes: &[u8]) {
    let mut secret = ls_redact::Secret::new("C", PAT.as_bytes());
    secret.basic_auth_user = Some("x-access-token".to_owned());
    let oracle = ls_redact::Redactor::new(&[secret]);
    assert!(
        oracle.find(bytes).is_empty(),
        "{what}: the credential is still there"
    );
}

/// A gateway bound to a mock upstream that answers every request with `reply`.
async fn hostile(reply: ResponseTemplate, services: Vec<GitService>) -> (Gateway, MockServer) {
    hostile_with(reply, services, Arc::new(MemoryAudit::default())).await
}

async fn hostile_with(
    reply: ResponseTemplate,
    services: Vec<GitService>,
    audit: Arc<MemoryAudit>,
) -> (Gateway, MockServer) {
    let up = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(reply)
        .mount(&up)
        .await;
    let binding = git_binding(RW, "acme/widgets", services, up.address().port());
    let gw = start_gateway_with(vec![binding], &[(RW, PAT.as_bytes().to_vec())], None, audit).await;
    (gw, up)
}

fn refs_url(gw: &Gateway) -> String {
    format!("{}/info/refs?service=git-upload-pack", gw.remote("widgets"))
}

#[tokio::test(flavor = "multi_thread")]
async fn git_redact_error_body_and_headers_echoing_the_credential() {
    let basic_b64 = B64.encode(format!("x-access-token:{PAT}"));
    let echo = format!(
        "denied for token {PAT}; header Authorization: Basic {basic_b64}; json {{\"t\":\"{PAT}\"}}"
    );
    let reply = ResponseTemplate::new(403)
        .insert_header("content-type", "text/plain")
        .insert_header("cache-control", format!("no-cache, echo={PAT}"))
        .insert_header("pragma", format!("Basic {basic_b64}"))
        // Not on the allow-list: dropped whole.
        .insert_header("x-echo", PAT)
        .insert_header("www-authenticate", format!("Basic realm=\"{PAT}\""))
        .set_body_string(echo);
    let (gw, up) = hostile(reply, vec![GitService::Fetch]).await;
    let r = http()
        .get(refs_url(&gw))
        .header("authorization", format!("Bearer {}", gw.token))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403, "the upstream status passes through");
    let mut head = String::new();
    for (n, v) in r.headers() {
        head.push_str(&format!("{n}: {}\n", String::from_utf8_lossy(v.as_bytes())));
    }
    assert!(r.headers().get("x-echo").is_none());
    assert!(r.headers().get("www-authenticate").is_none());
    assert_no_secret("response headers", head.as_bytes());
    assert!(
        r.headers()["cache-control"]
            .to_str()
            .unwrap()
            .contains("[REDACTED:SECRET]")
    );
    let body = r.text().await.unwrap();
    assert_no_secret("response body", body.as_bytes());
    assert!(body.contains("[REDACTED:SECRET]") && body.contains("denied for token"));
    // The injected credential did reach the upstream, in the one header.
    let seen = up.received_requests().await.unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0]
            .headers
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap(),
        basic(PAT)
    );
    // The ledger: one `git.fetch` carrying the upstream status.
    let events = gw.audit.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].kind, EventKind::GitFetch(Outcome::Ok));
    assert_eq!(events[0].status, Some(403));
    assert_no_secret("audit events", format!("{events:?}").as_bytes());
}

#[tokio::test(flavor = "multi_thread")]
async fn git_redact_withholds_what_it_cannot_scan() {
    let big = vec![b'a'; MAX_SCANNED_BODY + 1];
    for reply in [
        // A text body past the scan bound.
        ResponseTemplate::new(500)
            .insert_header("content-type", "text/plain")
            .set_body_bytes(big.clone()),
        // A compressed body: the redactor could not read it.
        ResponseTemplate::new(500)
            .insert_header("content-type", "text/plain")
            .insert_header("content-encoding", "gzip")
            .set_body_bytes(b"\x1f\x8b not really gzip".to_vec()),
        // A "success" that is not a Git stream is scanned like an error page.
        ResponseTemplate::new(200)
            .insert_header("content-type", "text/html")
            .set_body_bytes(big.clone()),
    ] {
        let (gw, _up) = hostile(reply, vec![GitService::Fetch]).await;
        let r = http()
            .get(refs_url(&gw))
            .header("authorization", format!("Bearer {}", gw.token))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 502);
        assert!(r.text().await.unwrap().contains("redaction_failed"));
        let events = gw.audit.events();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(
            events[0].kind,
            EventKind::GitFetch(Outcome::RedactionFailed)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn git_redact_git_streams_pass_through_raw() {
    // Binary pack-like data past the scan bound, a pkt-line length that a rewrite would break.
    let mut pack = b"001e# service=git-upload-pack\n0000PACK".to_vec();
    pack.extend((0..MAX_SCANNED_BODY * 2).map(|i| (i % 251) as u8));
    let reply = ResponseTemplate::new(200)
        .insert_header(
            "content-type",
            "application/x-git-upload-pack-advertisement",
        )
        .insert_header("cache-control", "no-cache")
        .set_body_bytes(pack.clone());
    let (gw, _up) = hostile(reply, vec![GitService::Fetch]).await;
    let r = http()
        .get(refs_url(&gw))
        .header("authorization", format!("Bearer {}", gw.token))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.bytes().await.unwrap().as_ref(), pack.as_slice());
    let events = gw.audit.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, EventKind::GitFetch(Outcome::Ok));
}

#[tokio::test(flavor = "multi_thread")]
async fn git_redact_allowed_header_values_are_replaced() {
    // A header the gateway passes back is scanned: the credential in it is replaced.
    let reply = ResponseTemplate::new(200)
        .insert_header(
            "content-type",
            "application/x-git-upload-pack-advertisement",
        )
        .insert_header("expires", format!("{PAT}{PAT}"))
        .set_body_bytes(b"0000".to_vec());
    let (gw, _up) = hostile(reply, vec![GitService::Fetch]).await;
    let r = http()
        .get(refs_url(&gw))
        .header("authorization", format!("Bearer {}", gw.token))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["expires"], "[REDACTED:SECRET][REDACTED:SECRET]");
}

#[tokio::test(flavor = "multi_thread")]
async fn git_redact_events_hold_ids_and_codes_only() {
    let pack = "PACKDATA-MARKER-9f3a";
    let reply = ResponseTemplate::new(200)
        .insert_header("content-type", "application/x-git-receive-pack-result")
        .set_body_bytes(b"000eunpack ok\n0000".to_vec());
    let (gw, up) = hostile(reply, vec![GitService::Fetch, GitService::Push]).await;
    let h = http();
    let auth = format!("Bearer {}", gw.token);
    let push = h
        .post(format!("{}/git-receive-pack", gw.remote("widgets")))
        .header("authorization", &auth)
        .header("content-type", "application/x-git-receive-pack-request")
        .body(pack.to_owned())
        .send()
        .await
        .unwrap();
    assert_eq!(push.status(), 200);
    let fetch = h
        .get(refs_url(&gw))
        .header("authorization", &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(fetch.status(), 200);
    assert_eq!(up.received_requests().await.unwrap().len(), 2);

    let events = gw.audit.events();
    let shape: Vec<_> = events
        .iter()
        .map(|e| (e.kind, e.method, e.status))
        .collect();
    assert_eq!(
        shape,
        [
            (
                EventKind::GitPush(Outcome::Ok),
                Some(AuditMethod::Post),
                Some(200)
            ),
            (
                EventKind::GitFetch(Outcome::Ok),
                Some(AuditMethod::Get),
                Some(200)
            ),
        ]
    );
    for e in &events {
        assert_eq!((e.agent_id, e.secret_id), (AGENT, RW));
        assert_eq!(e.host.as_deref(), Some("127.0.0.1"));
        assert!(e.attempt_id.is_none());
    }
    let text = format!("{:?}", gw.audit.stored());
    assert_no_secret("audit events", text.as_bytes());
    assert!(
        !text.contains(pack) && !text.contains("widgets"),
        "no pack data, no repository path"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn git_redact_denials_are_recorded_without_request_data() {
    let (gw, up) = hostile(ResponseTemplate::new(200), vec![GitService::Fetch]).await;
    let auth = format!("Bearer {}", gw.token);
    // A push with a fetch-only binding, then an unbound repository.
    let push = http()
        .post(format!("{}/git-receive-pack", gw.remote("widgets")))
        .header("authorization", &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(push.status(), 403);
    let other = http()
        .get(format!(
            "{}/git/127.0.0.1/acme/secret-repo-name.git/info/refs?service=git-upload-pack",
            gw.base
        ))
        .header("authorization", &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(other.status(), 403);
    assert!(up.received_requests().await.unwrap().is_empty());
    let events = gw.audit.events();
    assert_eq!(events.len(), 2);
    for e in &events {
        assert_eq!(e.kind, EventKind::GitDenied(Outcome::Denied));
        assert_eq!((e.agent_id, e.secret_id, e.status), (AGENT, RW, None));
    }
    let text = format!("{events:?}");
    assert!(
        !text.contains("secret-repo-name"),
        "the caller's path never reaches the ledger"
    );
    // An unauthenticated caller is not audited at all.
    let anon = http().get(refs_url(&gw)).send().await.unwrap();
    assert_eq!(anon.status(), 401);
    assert_eq!(gw.audit.events().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn git_redact_unaudited_response_is_withheld() {
    let audit = Arc::new(MemoryAudit {
        fail: true,
        ..MemoryAudit::default()
    });
    let reply = ResponseTemplate::new(200)
        .insert_header(
            "content-type",
            "application/x-git-upload-pack-advertisement",
        )
        .set_body_bytes(b"0000".to_vec());
    let (gw, _up) = hostile_with(reply, vec![GitService::Fetch], audit).await;
    let r = http()
        .get(refs_url(&gw))
        .header("authorization", format!("Bearer {}", gw.token))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 500);
    assert!(r.text().await.unwrap().contains("audit_failed"));
}

// ---- D1 task 5: a large push is streamed, not buffered ----

/// The private memory of this process in bytes (Linux; `None` elsewhere): the resident set without its file-backed
/// pages, which are mostly the test binary's own code being paged in (12 of the 17 MB the resident set grows by).
fn private_bytes() -> Option<usize> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let mut fields = statm.split_whitespace().skip(1).map(str::parse::<usize>);
    let (resident, shared) = (fields.next()?.ok()?, fields.next()?.ok()?);
    Some(resident.saturating_sub(shared) * 4096)
}

/// A 50 MB `git-receive-pack` body goes through the gateway to an upstream that drains it
/// slowly. The gateway must stream it: the upstream sees every byte with the injected
/// credential, and the process (gateway, upstream and client share it) never holds anything
/// near the body size. The gateway never reads the agent token's request body into memory.
#[tokio::test(flavor = "multi_thread")]
async fn git_large_push_is_streamed_with_bounded_memory() {
    use http_body_util::BodyExt as _;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    const TOTAL: usize = 50 * 1024 * 1024;
    const CHUNK: usize = 64 * 1024;
    // Generous for buffers and allocator slack, but far below the 50 MB body.
    const BOUND: usize = 20 * 1024 * 1024;

    let received = Arc::new(AtomicUsize::new(0));
    let authorized = Arc::new(AtomicUsize::new(0));
    let (rx, auth_seen) = (received.clone(), authorized.clone());
    let expected = basic(PAT);
    let app = Router::new().fallback(move |req: Request<Body>| {
        let (rx, auth_seen, expected) = (rx.clone(), auth_seen.clone(), expected.clone());
        async move {
            let ok = req
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v == expected);
            if ok {
                auth_seen.fetch_add(1, Ordering::SeqCst);
            }
            let mut body = req.into_body();
            while let Some(frame) = body.frame().await {
                if let Ok(data) = frame
                    .map(|f| f.into_data())
                    .unwrap_or(Ok(Default::default()))
                {
                    rx.fetch_add(data.len(), Ordering::SeqCst);
                }
                // A slow consumer: a buffering gateway would pile the body up here.
                tokio::time::sleep(Duration::from_micros(500)).await;
            }
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/x-git-receive-pack-result")
                .body(Body::from("000eunpack ok\n0000"))
                .unwrap()
        }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(l, app).await;
    });

    let binding = git_binding(
        RW,
        "acme/widgets",
        vec![GitService::Fetch, GitService::Push],
        up_port,
    );
    let gw = start_gateway(vec![binding], &[(RW, PAT.as_bytes().to_vec())], None).await;

    // Sample the private memory while the push runs.
    let base = private_bytes();
    let peak = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sampler = {
        let (peak, stop) = (peak.clone(), stop.clone());
        tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                if let Some(r) = private_bytes() {
                    peak.fetch_max(r, Ordering::SeqCst);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
    };

    // The agent side: a raw HTTP/1.1 request, the body written in chunks (no buffering).
    let addr = gw.base.trim_start_matches("http://").to_owned();
    let mut sock = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let head = format!(
        "POST /git/127.0.0.1/acme/widgets.git/git-receive-pack HTTP/1.1\r\nHost: {addr}\r\n\
         Authorization: Bearer {}\r\nContent-Type: application/x-git-receive-pack-request\r\n\
         Content-Length: {TOTAL}\r\nConnection: close\r\n\r\n",
        gw.token
    );
    sock.write_all(head.as_bytes()).await.unwrap();
    let chunk = vec![0xA5u8; CHUNK];
    for _ in 0..TOTAL / CHUNK {
        sock.write_all(&chunk).await.unwrap();
    }
    let mut reply = Vec::new();
    sock.read_to_end(&mut reply).await.unwrap();
    stop.store(true, Ordering::SeqCst);
    let _ = sampler.await;

    let reply = String::from_utf8_lossy(&reply);
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(reply.contains("unpack ok"), "{reply}");
    // Every byte reached the upstream, with the injected credential and no other.
    assert_eq!(received.load(Ordering::SeqCst), TOTAL);
    assert_eq!(authorized.load(Ordering::SeqCst), 1);
    assert!(!reply.contains(PAT));
    // The ledger records the push and nothing about the pack.
    let kinds: Vec<EventKind> = gw.audit.events().into_iter().map(|e| e.kind).collect();
    assert_eq!(kinds, vec![EventKind::GitPush(Outcome::Ok)], "{kinds:?}");

    if let Some(base) = base {
        let grew = peak.load(Ordering::SeqCst).saturating_sub(base);
        assert!(
            grew < BOUND,
            "private memory grew {grew} bytes during a {TOTAL} byte push (bound {BOUND})"
        );
    }
}
