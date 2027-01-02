#[test]
fn a_command_says_the_conversation_of_the_agent_that_runs_it() {
    let env = |name: &'static str, id: &'static str| {
        super::conversation(move |n| (n == name).then(|| id.to_owned()))
    };
    assert_eq!(env("CLAUDE_CODE_SESSION_ID", "c-1").as_deref(), Some("c-1"));
    assert_eq!(env("CODEX_SESSION_ID", "c-2").as_deref(), Some("c-2"));
    assert_eq!(env("CODEX_SESSION_ID", "a b"), None);
    assert_eq!(env("OTHER", "c-3"), None);

    let state = Server::json(vec![]).agent();
    assert!(state.said().is_empty());
    assert!(
        state
            .git_credential_lines()
            .starts_with("username=locksmith-agent\n")
    );
    let state = state.in_conversation(Some("c-1"));
    assert_eq!(state.said()["x-locksmith-conversation"], "c-1");
    assert!(
        state
            .git_credential_lines()
            .starts_with("username=conversation=c-1\n")
    );
    assert!(state.in_conversation(None).said().is_empty());
}

#[test]
fn http_fail_403_hints() {
    let forbidden = reqwest::StatusCode::FORBIDDEN;
    let no_grant = super::http_fail(forbidden, br#"{"type":"no_grant"}"#, "relay");
    assert!(
        no_grant
            .message
            .contains("(not granted: ask an owner or admin"),
        "{}",
        no_grant.message
    );
    let relay = super::http_fail(forbidden, br#"{"type":"forbidden"}"#, "relay");
    assert!(
        relay.message.contains("host is the one bound"),
        "{}",
        relay.message
    );
    let internal = super::http_fail(forbidden, br#"{"error":"denied_address"}"#, "relay");
    assert!(
        internal.message.contains("LOCKSMITH_INTERNAL_HOSTS"),
        "{}",
        internal.message
    );
    let prod = super::http_fail(forbidden, br#"{"error":"binding_required"}"#, "relay");
    assert!(
        prod.message.contains("production environment"),
        "{}",
        prod.message
    );
    let blocked = super::http_fail(forbidden, br#"{"error":"agent_blocked"}"#, "grants");
    assert!(
        blocked.message.contains("an admin blocked this agent"),
        "{}",
        blocked.message
    );
    assert!(relay.message.contains("Bindings page"), "{}", relay.message);
    let removed = super::http_fail(forbidden, br#"{"error":"member_removed"}"#, "grants");
    assert!(
        removed
            .message
            .contains("no longer a member of this workspace"),
        "{}",
        removed.message
    );
    let suspended = super::http_fail(forbidden, br#"{"error":"account_suspended"}"#, "grants");
    assert!(
        suspended.message.contains("is suspended"),
        "{}",
        suspended.message
    );
    let deleted = super::http_fail(forbidden, br#"{"error":"workspace_deleted"}"#, "grants");
    assert!(
        deleted.message.contains("workspace was deleted"),
        "{}",
        deleted.message
    );
    // A hold reads the same on sign-in (`423`) and on every gateway call (`403`).
    let relay_held = super::http_fail(forbidden, br#"{"error":"workspace_held"}"#, "grants");
    assert_eq!(
        relay_held.message,
        format!(
            "grants refused: {} (403 workspace_held)",
            super::WORKSPACE_HELD
        )
    );
    let held = super::http_fail(
            reqwest::StatusCode::LOCKED,
            br#"{"type":"urn:locksmith:problem:workspace-held","title":"Workspace activity paused","detail":"DETAIL_CANARY"}"#,
            "login",
        );
    assert!(
        held.message
            .starts_with("login refused: this workspace is paused"),
        "{}",
        held.message
    );
    assert!(!held.message.contains("DETAIL_CANARY"), "{}", held.message);
    let grants = super::http_fail(forbidden, br#"{"type":"forbidden"}"#, "grants");
    assert!(grants.message.ends_with("(refused)"), "{}", grants.message);
    assert!(!grants.message.contains("host"), "{}", grants.message);
}

use super::*;

#[test]
fn a_body_hash_is_the_hex_sha256_cloudfront_checks() {
    assert_eq!(
        body_sha256(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        body_sha256(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn endpoint_rules() {
    assert!(parse_endpoint("https://gw.example.com/").is_ok());
    assert!(parse_endpoint("http://127.0.0.1:8080").is_ok());
    assert!(parse_endpoint("http://localhost:8080").is_ok());
    assert!(parse_endpoint("http://gw.example.com").is_err());
    assert!(parse_endpoint("https://u:p@gw.example.com").is_err());
    assert!(parse_endpoint("https://gw.example.com/?x=1").is_err());
    assert!(parse_endpoint("ftp://gw.example.com").is_err());
    assert_eq!(
        parse_endpoint("https://gw.example.com/").ok().as_deref(),
        Some("https://gw.example.com")
    );
}

#[test]
fn error_slug_is_fixed_vocabulary() {
    assert_eq!(
        error_slug(br#"{"error":"no_grant","request_id":"x"}"#),
        "no_grant"
    );
    assert_eq!(
        error_slug(br#"{"error":"has spaces and lse_SECRET"}"#),
        "unknown"
    );
    assert_eq!(error_slug(b"not json lse_SECRET"), "unknown");
}

#[test]
fn uuid_validation() {
    assert!(uuid_like("0191a3b2-7c1e-7a3f-8b2d-5e6f7a8b9c0d").is_ok());
    assert_eq!(uuid_like("nope").unwrap_err().kind, ErrorKind::Usage);
}

#[test]
fn credential_headers_are_refused() {
    let h = |n: &str| vec![(n.to_owned(), "x".to_owned())];
    for n in ["Authorization", "COOKIE", " proxy-authorization "] {
        let e = reject_credential_headers(&h(n)).unwrap_err();
        assert_eq!(e.kind, ErrorKind::Usage);
        assert!(e.message.contains("not allowed"), "{}", e.message);
    }
    assert!(reject_credential_headers(&h("x-api-version")).is_ok());
}

#[test]
fn relay_output_json_falls_back_to_base64() {
    let o = RelayOutput {
        status: 200,
        headers: vec![],
        body: vec![0xff, 0x00],
    };
    let v = o.to_json();
    assert!(v.get("body").is_none());
    assert_eq!(v["body_base64"], "/wA=");
}

const TOKEN: &str = "eyJhbGciOi.TOKEN_CANARY_0123456789.SIGNATURE_CANARY";
const SECRET_ID: &str = "0191a3b2-7c1e-7a3f-8b2d-5e6f7a8b9c0d";
const KMS_KEY: &str = "kms_abcdefghijklmn";

/// A server that gives each request the next of `answers` (status, extra header lines, body), and its address.
/// `requests()` returns what it was sent, whole.
pub(crate) struct Server {
    pub(crate) url: String,
    heard: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl Server {
    pub(crate) fn new(answers: Vec<(u16, &'static str, Vec<u8>)>) -> Self {
        use std::io::{BufRead as _, BufReader};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let heard = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = heard.clone();
        std::thread::spawn(move || {
            for (status, headers, body) in answers {
                let (mut sock, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(sock.try_clone().unwrap());
                let (mut request, mut len) = (String::new(), 0);
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
                        len = n.trim().parse().unwrap();
                    }
                    request.push_str(&line);
                    if line == "\r\n" {
                        break;
                    }
                }
                let mut sent = vec![0u8; len];
                reader.read_exact(&mut sent).unwrap();
                request.push_str(&String::from_utf8_lossy(&sent));
                log.lock().unwrap().push(request);
                let head = format!(
                    "HTTP/1.1 {status} X\r\nconnection: close\r\ncontent-length: {}\r\n{headers}\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes());
                let _ = sock.write_all(&body);
            }
        });
        Self { url, heard }
    }

    pub(crate) fn json(answers: Vec<(u16, Value)>) -> Self {
        Self::new(
            answers
                .into_iter()
                .map(|(s, v)| (s, "", v.to_string().into_bytes()))
                .collect(),
        )
    }

    pub(crate) fn requests(&self) -> Vec<String> {
        self.heard.lock().unwrap().clone()
    }

    /// An agent signed in to this server.
    pub(crate) fn agent(&self) -> State {
        State {
            token: SecretString::from(TOKEN),
            expires_at: now_unix() + 900,
            control_plane_url: self.url.clone(),
            gateway_url: self.url.clone(),
            conversation: None,
        }
    }
}

fn relay_of(body: Option<RelayBody>) -> RelayRequest {
    RelayRequest {
        secret_id: SECRET_ID.into(),
        version: Some(1),
        method: "POST".into(),
        url: "https://api.example.com/".into(),
        headers: vec![],
        body,
    }
}

fn message<T>(r: Result<T>) -> String {
    r.err().unwrap().message
}

#[test]
fn binary_bodies_cross_the_relay_whole_and_the_agents_token_does_not() {
    let echo = [b"\xff\x00 ", TOKEN.as_bytes()].concat();
    let s = Server::json(vec![
        (
            200,
            json!({"status": 200, "body_base64": B64.encode(&echo)}),
        ),
        (200, json!({"status": 204})),
    ]);
    let st = s.agent();
    let out = relay(&st, relay_of(Some(RelayBody::Bytes(vec![0xff, 0x00])))).unwrap();
    assert!(out.body.starts_with(b"\xff\x00 "));
    assert!(!String::from_utf8_lossy(&out.body).contains("CANARY"));
    let empty = relay(&st, relay_of(Some(RelayBody::Bytes(b"text".to_vec())))).unwrap();
    assert_eq!((empty.status, empty.body.len()), (204, 0));
    let sent = s.requests();
    assert!(sent[0].contains(r#""body_base64":"/wA=""#), "{}", sent[0]);
    assert!(sent[1].contains(r#""body":"text""#), "{}", sent[1]);
}

#[test]
fn an_answer_that_is_not_the_gateways_is_refused_without_repeating_it() {
    let odd = || (200, "", b"<html>CANARY</html>".to_vec());
    let bad_base64 = json!({"status": 200, "body_base64": "CANARY!"});
    let s = Server::new(vec![
        odd(),
        odd(),
        odd(),
        odd(),
        (200, "", bad_base64.to_string().into_bytes()),
    ]);
    let st = s.agent();
    for m in [
        message(relay(&st, relay_of(None))),
        message(grants(&st)),
        message(kms_call(&st, KMS_KEY, "sign", Zeroizing::new(vec![]))),
        message(aws_credentials(&st, Some(900))),
        message(relay(&st, relay_of(None))),
    ] {
        assert!(!m.contains("CANARY"), "{m}");
        assert!(
            m.contains("unexpected response") || m.contains("smith doctor"),
            "{m}"
        );
    }
    let huge = Server::new(vec![(200, "", vec![b' '; MAX_RESPONSE as usize + 1])]);
    assert_eq!(
        message(grants(&huge.agent())),
        "the server response is too large"
    );
}

/// Each refusal tells the agent what to do next, because the agent repeats it to a person.
#[test]
fn a_refused_call_says_what_to_do_next() {
    for (status, slug, says) in [
        (401, "invalid_token", "not accepted"),
        (403, "agents_paused", "resume agents"),
        (
            403,
            "approval_required",
            "send it again once it is approved",
        ),
        (403, "approval_denied", "a person denied this call"),
        (403, "limit_denied", "do not allow this method or path"),
        (429, "approvals_busy", "already wait for an approval"),
        (429, "rate_limited", "wait a moment"),
        (502, "secret_too_short", "shorter than 8 characters"),
        (502, "secret_unusable", "check its value and its binding"),
        (502, "response_withheld", "could not be made safe to show"),
        (500, "internal", "relay failed: 500 internal"),
    ] {
        let s = Server::json(vec![(status, json!({"error": slug, "detail": "CANARY"}))]);
        let m = message(relay(&s.agent(), relay_of(None)));
        assert!(m.contains(says) && m.contains(slug), "{slug}: {m}");
        assert!(!m.contains("CANARY"), "{m}");
    }
}

#[test]
fn google_credentials_come_out_whole_or_with_what_to_do_next() {
    let answer = |token: &str, account: &str| json!({ "access_token": token, "expires_in": 900, "service_account": account });
    let s = Server::json(vec![(
        200,
        answer("ya29.a-b_c", "a@b.iam.gserviceaccount.com"),
    )]);
    let t = gcp_credentials(&s.agent(), Some("id"), Some(900)).unwrap();
    assert_eq!(t.access_token.as_str(), "ya29.a-b_c");
    assert!((895..=900).contains(&(t.expires_at - now_unix())));

    // Nothing that would break out of a file, a header or a JSON string.
    for bad in [
        answer("ya29\"", "a@b.example"),
        answer("ya29\nx", "a@b.example"),
        answer("", "a@b.example"),
        answer("ya29", "a@b\r\nX: y"),
        json!({ "error": "CANARY" }),
    ] {
        let s = Server::json(vec![(200, bad)]);
        let m = message(gcp_credentials(&s.agent(), None, None));
        assert!(m.contains("smith doctor") && !m.contains("CANARY"), "{m}");
    }

    for (status, slug, says) in [
        (403, "approval_required", "once it is approved"),
        (403, "vend_disabled", "Bindings page"),
        (403, "grant_not_enforceable", "smith relay"),
        (403, "access_ends_soon", "more time"),
        (400, "binding_ambiguous", "--secret-id"),
        (403, "no_grant", "smith grants"),
    ] {
        let s = Server::json(vec![(status, json!({"error": slug, "detail": "CANARY"}))]);
        let m = message(gcp_credentials(&s.agent(), None, None));
        assert!(m.contains(says) && m.contains(slug), "{slug}: {m}");
        assert!(!m.contains("CANARY"), "{m}");
    }
}

#[test]
fn a_kms_call_is_checked_here_and_answered_without_the_agents_token() {
    let s = Server::json(vec![
        (200, json!({"plaintext": "aGk=", "note": TOKEN})),
        (403, json!({"error": "denied"})),
        (404, json!({"error": "key_not_found"})),
    ]);
    let st = s.agent();
    let call = |key: &str, op: &str| {
        kms_call(
            &st,
            key,
            op,
            Zeroizing::new(br#"{"ciphertext":"eA=="}"#.to_vec()),
        )
    };
    for (key, op) in [
        ("../grants", "sign"),
        ("kms_short", "sign"),
        (KMS_KEY, "delete"),
    ] {
        assert_eq!(
            call(key, op).err().unwrap().kind,
            ErrorKind::Usage,
            "{key} {op}"
        );
    }
    let v: Value = serde_json::from_str(&call(KMS_KEY, "decrypt").unwrap()).unwrap();
    assert_eq!(v["plaintext"], "aGk=");
    assert!(!v.to_string().contains("CANARY"), "{v}");
    assert!(message(call(SECRET_ID, "sign")).contains("has a grant on the key"));
    assert!(message(call(KMS_KEY, "sign")).contains("no such key"));
    let sent = s.requests();
    assert_eq!(sent.len(), 3, "a refused argument reaches nobody");
    assert!(sent[0].starts_with(&format!("POST /v1/kms/keys/{KMS_KEY}/decrypt ")));
    assert!(sent[0].ends_with(r#"{"ciphertext":"eA=="}"#));
}

#[test]
fn grants_keep_only_what_an_agent_may_see() {
    let s = Server::json(vec![(
        200,
        json!({"agent_id": "a", "grants": [
            {"secret_id": SECRET_ID, "secret_name": "K", "mode": "relay", "value": "CANARY",
             "public_id": "sec_abcdefghijklmn", "current_version": 3},
            {"secret_id": SECRET_ID, "public_id": "CANARY<b>", "current_version": "CANARY"},
        ]}),
    )]);
    let v = grants(&s.agent()).unwrap();
    assert_eq!(v["grants"][0]["public_id"], "sec_abcdefghijklmn");
    assert_eq!(v["grants"][0]["current_version"], 3);
    assert!(!v.to_string().contains("CANARY"), "{v}");
}

#[test]
fn the_doctor_learns_the_status_and_slug_only() {
    let s = Server::json(vec![
        (200, json!({"grants": []})),
        (403, json!({"error": "agents_paused", "detail": "CANARY"})),
    ]);
    let st = s.agent();
    assert_eq!(gateway_access(&st).unwrap(), (200, String::new()));
    assert_eq!(gateway_access(&st).unwrap(), (403, "agents_paused".into()));
}

#[test]
fn a_gateway_that_is_not_there_is_named_as_that() {
    let mut st = Server::json(vec![]).agent();
    st.gateway_url = "http://127.0.0.1:1".into();
    assert_eq!(message(grants(&st)), "cannot connect to the server");
    assert!(message(aws_credentials(&st, None)).contains("smith doctor"));
}
