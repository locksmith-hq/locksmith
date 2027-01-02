//! The secret never comes back to the agent.

use super::*;

/// Spec "Echoed secret is redacted": plain, base64 (every offset, both alphabets), URL and
/// hex, in the body and in headers.
#[tokio::test]
async fn echoed_secret_is_redacted_in_every_encoding() {
    let h = harness(Setup::default()).await;
    let mut cases: Vec<(String, String)> = vec![
        ("plain".into(), format!("you sent {}", injected())),
        ("url".into(), format!("q={}", percent(VALUE))),
        (
            "url-lower".into(),
            format!("q={}", percent_case(VALUE, false)),
        ),
        ("hex".into(), format!("h={}", hex(VALUE))),
        (
            "hex-upper".into(),
            format!("h={}", hex(VALUE).to_uppercase()),
        ),
        (
            "json".into(),
            serde_json::json!({ "echo": std::str::from_utf8(VALUE).unwrap() }).to_string(),
        ),
    ];
    for prefix in ["", "x", "xy"] {
        let mut data = prefix.as_bytes().to_vec();
        data.extend_from_slice(VALUE);
        data.extend_from_slice(b"tail");
        cases.push((format!("b64-{}", prefix.len()), B64.encode(&data)));
        cases.push((
            format!("b64url-{}", prefix.len()),
            URL_SAFE_NO_PAD.encode(&data),
        ));
    }
    for (name, body) in &cases {
        Mock::given(method("GET"))
            .and(path(format!("/echo/{name}")))
            .respond_with(ResponseTemplate::new(200).set_body_string(body.clone()))
            .mount(&h.upstream)
            .await;
    }
    for (name, _) in &cases {
        let (status, raw) = h
            .relay_get(SECRET, &format!("{}/echo/{name}", h.origin()))
            .await;
        assert_eq!(status, StatusCode::OK, "{name}");
        let env = envelope(&raw);
        let body = env.body.expect("text body");
        assert!(body.contains("[REDACTED:SECRET]"), "{name}: no marker");
        assert_clean(name, &raw);
    }

    // Headers: echoed in a value (plain, base64, hex) and as a header name.
    Mock::given(method("GET"))
        .and(path("/echo-headers"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-echo-auth", injected().as_str())
                .insert_header("x-echo-b64", B64.encode(VALUE).as_str())
                .insert_header("x-echo-hex", hex(VALUE).as_str())
                .insert_header("set-cookie", format!("s={}", percent(VALUE)).as_str())
                .insert_header(format!("x-{}", hex(VALUE)).as_str(), "name-echo"),
        )
        .mount(&h.upstream)
        .await;
    let (status, raw) = h
        .relay_get(SECRET, &format!("{}/echo-headers", h.origin()))
        .await;
    assert_eq!(status, StatusCode::OK);
    let env = envelope(&raw);
    let auth = env
        .headers
        .iter()
        .find(|(n, _)| n == "x-echo-auth")
        .unwrap();
    assert_eq!(auth.1, "Bearer [REDACTED:SECRET]");
    assert_clean("echoed headers", &raw);

    // Binary body: redacted before it is base64-wrapped for the caller.
    let mut bin = vec![0xff, 0xfe, 0x00];
    bin.extend_from_slice(VALUE);
    Mock::given(method("GET"))
        .and(path("/echo-binary"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(bin))
        .mount(&h.upstream)
        .await;
    let (_, raw) = h
        .relay_get(SECRET, &format!("{}/echo-binary", h.origin()))
        .await;
    let env = envelope(&raw);
    let decoded = B64.decode(env.body_base64.expect("binary body")).unwrap();
    assert_clean("binary body", &decoded);
    assert!(decoded.ends_with(b"[REDACTED:SECRET]"));
    h.assert_audit_clean();
}

/// Task 4.2: base32 (RFC 4648, padded or not, both cases), UTF-16LE/BE and `\u`-escaped
/// forms of the value never reach the caller, in the body or in a header.
#[tokio::test]
async fn echoed_secret_is_redacted_in_base32_utf16_and_json_u() {
    fn b32(pad: bool, lower: bool) -> Vec<u8> {
        const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut out = Vec::new();
        for g in VALUE.chunks(5) {
            let mut n = 0u64;
            for i in 0..5 {
                n = (n << 8) | u64::from(*g.get(i).unwrap_or(&0));
            }
            let chars = (g.len() * 8).div_ceil(5);
            for i in 0..8 {
                if i < chars {
                    let c = A[((n >> (35 - 5 * i)) & 31) as usize];
                    out.push(if lower { c.to_ascii_lowercase() } else { c });
                } else if pad {
                    out.push(b'=');
                }
            }
        }
        out
    }
    fn u16s(be: bool) -> Vec<u8> {
        VALUE
            .iter()
            .flat_map(|&b| if be { [0, b] } else { [b, 0] })
            .collect()
    }
    fn ju(upper: bool) -> Vec<u8> {
        VALUE
            .iter()
            .flat_map(|&b| {
                if upper {
                    format!("\\u{b:04X}")
                } else {
                    format!("\\u{b:04x}")
                }
                .into_bytes()
            })
            .collect()
    }
    let h = harness(Setup::default()).await;
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("b32", b32(true, false)),
        ("b32-nopad", b32(false, false)),
        ("b32-lower", b32(true, true)),
        ("b32-lower-nopad", b32(false, true)),
        ("utf16le", u16s(false)),
        ("utf16be", u16s(true)),
        ("json-u", ju(false)),
        ("json-u-upper", ju(true)),
    ];
    for (name, enc) in &mut cases {
        let mut body = b"pre ".to_vec();
        body.append(enc);
        body.extend_from_slice(b" post");
        Mock::given(method("GET"))
            .and(path(format!("/echo/{name}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
            .mount(&h.upstream)
            .await;
        let (status, raw) = h
            .relay_get(SECRET, &format!("{}/echo/{name}", h.origin()))
            .await;
        assert_eq!(status, StatusCode::OK, "{name}");
        let env = envelope(&raw);
        let got = match (env.body, env.body_base64) {
            (Some(t), _) => t.into_bytes(),
            (None, Some(b)) => B64.decode(b).unwrap(),
            _ => panic!("{name}: no body"),
        };
        assert!(
            String::from_utf8_lossy(&got).contains("[REDACTED:SECRET]"),
            "{name}: no marker"
        );
        assert_clean(name, &got);
    }
    // Headers (ASCII forms only).
    let b32h = String::from_utf8(b32(false, true)).unwrap();
    let juh = String::from_utf8(ju(false)).unwrap();
    Mock::given(method("GET"))
        .and(path("/echo-headers-new"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-echo-b32", b32h.as_str())
                .insert_header("x-echo-ju", juh.as_str()),
        )
        .mount(&h.upstream)
        .await;
    let (_, raw) = h
        .relay_get(SECRET, &format!("{}/echo-headers-new", h.origin()))
        .await;
    let env = envelope(&raw);
    for n in ["x-echo-b32", "x-echo-ju"] {
        let v = &env.headers.iter().find(|(k, _)| k == n).unwrap().1;
        assert_eq!(v, "[REDACTED:SECRET]", "{n}");
    }
    h.assert_audit_clean();
}

/// Fail closed: an encoding the redactor cannot scan, or an oversized body, is withheld.
#[tokio::test]
async fn unscannable_responses_are_withheld() {
    let h = harness(Setup::default()).await;
    Mock::given(method("GET"))
        .and(path("/gzip"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-encoding", "gzip")
                .set_body_bytes(VALUE.to_vec()),
        )
        .mount(&h.upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/big"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'a'; 64 * 1024 + 1]))
        .mount(&h.upstream)
        .await;
    for p in ["gzip", "big"] {
        let (status, raw) = h.relay_get(SECRET, &format!("{}/{p}", h.origin())).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{p}");
        assert!(String::from_utf8_lossy(&raw).contains("response_withheld"));
        assert_clean(p, &raw);
    }
    assert_eq!(h.outcomes(), ["redaction_failed", "redaction_failed"]);
    assert!(h.closing().iter().all(|(_, e)| e.status == Some(200)));
    h.assert_audit_clean();
    // The relay asked for an unencoded response.
    let reqs = h.upstream.received_requests().await.unwrap();
    assert!(reqs.iter().all(|r| {
        r.headers
            .get("accept-encoding")
            .is_some_and(|v| v == "identity")
    }));
}

/// A raw HTTP/1.1 upstream on `port` (wiremock's hyper would rewrite `Transfer-Encoding`):
/// each connection gets `head` (status line and headers, no blank line) and `body`, chunked.
fn raw_upstream(port: u16, head: &'static str, body: Vec<u8>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
            }
            let mut out = format!("{head}\r\nconnection: close\r\n\r\n").into_bytes();
            out.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
            out.extend_from_slice(&body);
            out.extend_from_slice(b"\r\n0\r\n\r\n");
            let _ = stream.write_all(&out);
        }
    });
}

/// Adversarial case G2: a `Transfer-Encoding` coding other than `chunked` (here with no
/// `Content-Encoding`) is withheld as `redaction_failed`, in any case, list or header split.
#[tokio::test]
async fn non_chunked_transfer_codings_are_withheld() {
    for head in [
        "HTTP/1.1 200 OK\r\ntransfer-encoding: gzip, chunked",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: GZip ,Chunked",
        "HTTP/1.1 200 OK\r\ntransfer-encoding: gzip\r\ntransfer-encoding: chunked",
    ] {
        let h = harness(Setup::default()).await;
        raw_upstream(h.dead_port, head, VALUE.to_vec());
        let (status, raw) = h.relay_get(DEAD, &format!("{}/x", h.dead_origin())).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{head:?}");
        assert!(String::from_utf8_lossy(&raw).contains("response_withheld"));
        assert_clean("withheld response", &raw);
        assert_eq!(h.outcomes(), ["redaction_failed"], "{head:?}");
        assert!(h.closing().iter().all(|(_, e)| e.status == Some(200)));
        h.assert_audit_clean();
    }
}

/// A plain `Transfer-Encoding: chunked` response still relays, redacted, without the header.
#[tokio::test]
async fn chunked_transfer_encoding_still_relays() {
    let h = harness(Setup::default()).await;
    raw_upstream(
        h.dead_port,
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\ncontent-type: text/plain",
        [b"hello ", VALUE, b" bye"].concat(),
    );
    let (status, raw) = h.relay_get(DEAD, &format!("{}/x", h.dead_origin())).await;
    assert_eq!(status, StatusCode::OK);
    assert_clean("chunked response", &raw);
    let env = envelope(&raw);
    assert_eq!(env.status, 200);
    let body = env.body.expect("text body");
    assert!(
        body.starts_with("hello ") && body.ends_with(" bye"),
        "body relayed"
    );
    assert!(body.contains("[REDACTED:SECRET]"));
    assert!(
        env.headers
            .iter()
            .all(|(n, _)| !n.eq_ignore_ascii_case("transfer-encoding")),
        "hop-by-hop header dropped"
    );
    assert_eq!(h.outcomes(), ["ok"]);
    h.assert_audit_clean();
}

/// Spec "Failure paths do not leak": unwrap failure, unreachable upstream, upstream timeout.
#[tokio::test]
async fn failure_paths_leak_nothing_and_are_audited() {
    // Unwrap fails (KMS error).
    let h = harness(Setup {
        bao_ok: false,
        ..Setup::default()
    })
    .await;
    let (status, raw) = h.relay_get(SECRET, &format!("{}/x", h.origin())).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(String::from_utf8_lossy(&raw).contains("secret_unavailable"));
    assert!(
        !String::from_utf8_lossy(&raw).contains("internal error"),
        "no KMS text"
    );
    assert_eq!(Harness::hits(&h.upstream).await, 0);
    // Unknown version: 404, nothing unwrapped.
    let (status, _) = h
            .call(
                Some(h.token.as_str()),
                serde_json::json!({ "secret_id": SECRET, "version": 9, "method": "GET", "url": format!("{}/x", h.origin()) }),
            )
            .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(h.outcomes(), ["decrypt_failed", "material_error"]);

    let h = harness(Setup::default()).await;
    // Unreachable upstream.
    let (status, raw) = h.relay_get(DEAD, &format!("{}/x", h.dead_origin())).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(String::from_utf8_lossy(&raw).contains("upstream_unreachable"));
    assert_clean("unreachable", &raw);

    // Upstream timeout (echoing the secret, too late to matter).
    Mock::given(method("GET"))
        .and(path("/slow"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(3))
                .set_body_bytes(VALUE.to_vec()),
        )
        .mount(&h.upstream)
        .await;
    let (status, raw) = h.relay_get(SECRET, &format!("{}/slow", h.origin())).await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    assert_clean("timeout", &raw);
    assert_eq!(h.outcomes(), ["upstream_unreachable", "upstream_timeout"]);
    h.assert_audit_clean();
}

#[tokio::test]
async fn short_secrets_are_refused_fail_closed() {
    // A value too short for encoded-form matching is not relayed.
    let h = harness(Setup::default()).await;
    let short = seal(ORG, SECRET, 2, b"1234567");
    Mock::given(method("GET"))
        .and(path(format!(
            "/internal/v1/secrets/{SECRET}/versions/2/material"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(short.json(SECRET, 2)))
        .with_priority(1)
        .mount(&h.cp)
        .await;
    // The stub KMS returns version 1's DEK; version 2 needs its own.
    h.bao.reset().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": { "plaintext": B64.encode(short.dek) }
        })))
        .mount(&h.bao)
        .await;
    let (status, raw) = h
            .call(
                Some(h.token.as_str()),
                serde_json::json!({ "secret_id": SECRET, "version": 2, "method": "GET", "url": format!("{}/x", h.origin()) }),
            )
            .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(Harness::hits(&h.upstream).await, 0);
    assert!(String::from_utf8_lossy(&raw).contains("secret_too_short"));
    // Nothing was sent, so nothing was withheld: not a redaction failure.
    assert_eq!(h.outcomes(), ["inject_failed"]);
}

/// Trace-level logs of the success and failure paths (including reqwest/hyper) hold no
/// encoding of the value.
#[tokio::test]
async fn logs_hold_no_secret() {
    let cap = crate::test_capture::start();

    let h = harness(Setup::default()).await;
    Mock::given(method("GET"))
        .and(path("/echo"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-echo", injected().as_str())
                .set_body_string(injected()),
        )
        .mount(&h.upstream)
        .await;
    let (status, _) = h.relay_get(SECRET, &format!("{}/echo", h.origin())).await;
    assert_eq!(status, StatusCode::OK);
    h.relay_get(SECRET, "http://evil.test/x").await;
    h.relay_get(DEAD, &format!("{}/x", h.dead_origin())).await;
    let no_grant = harness(Setup::default()).await;
    no_grant.grants.set(AGENT, Vec::new());
    no_grant
        .relay_get(SECRET, &format!("{}/x", no_grant.origin()))
        .await;
    let failing = harness(Setup {
        bao_ok: false,
        ..Setup::default()
    })
    .await;
    failing
        .relay_get(SECRET, &format!("{}/x", failing.origin()))
        .await;

    assert!(
        cap.scoped(crate::test_capture::Which::Plain)
            .contains("relay"),
        "capture saw the relay span"
    );
    assert_clean("trace logs", &cap.all(crate::test_capture::Which::Plain));
}
