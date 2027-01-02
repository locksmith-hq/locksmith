use super::*;

fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (name, value) in pairs {
        h.append(*name, value.parse().unwrap());
    }
    h
}

fn preview(url: &str, h: &HeaderMap) -> serde_json::Value {
    let url = url::Url::parse(url).unwrap();
    serde_json::to_value(Preview::of(&HeldCall {
        agent_id: Uuid::nil(),
        session: Session::default(),
        secret_id: Uuid::nil(),
        rule_sha256: "",
        method: "DELETE",
        url: &url,
        headers: h,
        body: b"",
    }))
    .unwrap()
}

#[test]
fn a_call_is_known_by_its_method_url_headers_and_body() {
    let u = url::Url::parse("https://api.example.com/v1/x?a=1").unwrap();
    let sent = [("content-type", "application/json"), ("x-account", "a1")];
    let h = headers(&sent);
    let a = payload_sha256("POST", &u, &h, b"{}");
    assert_eq!(a.len(), 64);
    assert_ne!(a, payload_sha256("PUT", &u, &h, b"{}"));
    assert_ne!(a, payload_sha256("POST", &u, &h, b"{ }"));
    let other = url::Url::parse("https://api.example.com/v1/x?a=2").unwrap();
    assert_ne!(a, payload_sha256("POST", &other, &h, b"{}"));
    // The same headers in another order are the same call; what only names the client may change.
    let same = headers(&[
        ("user-agent", "agent/2"),
        ("x-account", "a1"),
        ("idempotency-key", "7"),
        ("content-type", "application/json"),
    ]);
    assert_eq!(a, payload_sha256("POST", &u, &same, b"{}"));
    // One changed, added, repeated or left out is another call, and so are two values swapped.
    for other in [
        &[sent[0], ("x-account", "a2")][..],
        &[sent[0], sent[1], ("x-dry-run", "false")],
        &[sent[0], sent[1], sent[1]],
        &[sent[0]],
    ] {
        assert_ne!(a, payload_sha256("POST", &u, &headers(other), b"{}"));
    }
    let [ab, ba] = [["a", "b"], ["b", "a"]].map(|v| headers(&[("x-t", v[0]), ("x-t", v[1])]));
    assert_ne!(
        payload_sha256("GET", &u, &ab, b""),
        payload_sha256("GET", &u, &ba, b"")
    );
}

#[test]
fn a_target_is_the_method_origin_and_path() {
    let of = |method: &str, url: &str| target_sha256(method, &url::Url::parse(url).unwrap());
    let a = of("POST", "https://api.example.com/v1/x?a=1");
    assert_eq!(a, of("POST", "https://api.example.com/v1/x?a=2"));
    for (method, url) in [
        ("PUT", "https://api.example.com/v1/x"),
        ("POST", "https://api.example.com/v1/x/y"),
        ("POST", "https://api.example.com:8443/v1/x"),
        ("POST", "https://other.example.com/v1/x"),
    ] {
        assert_ne!(a, of(method, url), "{method} {url}");
    }
}

#[test]
fn the_query_and_headers_are_shown_without_their_credentials() {
    let key = format!("sk_live_{}", "a1".repeat(12));
    let h = headers(&[
        ("x-account", "acct_12"),
        ("cookie", "sid=canary-cookie"),
        ("x-api-key", "canary-key"),
        ("x-auth", "canary-auth"),
        ("x-note", &format!("use {key}")),
        ("user-agent", "agent/2"),
    ]);
    let url = format!(
        "https://api.example.com/hooks/{key}?all=true&all=false&sig=canary-sig&api_key=canary-q&to=a%E2%80%AEb&n=1%0Ax=2"
    );
    let p = preview(&url, &h);
    assert_eq!(
        p["query"]["text"],
        "all=true\nall=false\nsig=[REDACTED]\napi_key=[REDACTED]\nto=a\\u{202e}b\nn=1 x=2"
    );
    assert_eq!(p["query"]["redacted"], true);
    assert_eq!(p["path"], "/hooks/[REDACTED]");
    assert_eq!(
        p["headers"],
        serde_json::json!([
            {"name": "cookie", "text": "[REDACTED]"},
            {"name": "x-account", "text": "acct_12"},
            {"name": "x-api-key", "text": "[REDACTED]"},
            {"name": "x-auth", "text": "[REDACTED]"},
            {"name": "x-note", "text": "use [REDACTED]"},
        ])
    );
    let all = p.to_string();
    assert!(
        !all.contains("canary") && !all.contains("sk_live_"),
        "{all}"
    );
    // Nothing to say is not said.
    let p = preview("https://api.example.com/x", &HeaderMap::new());
    for absent in ["query", "headers", "truncated", "headers_truncated", "body"] {
        assert!(p.get(absent).is_none(), "{absent}");
    }
}

#[test]
fn what_is_too_long_to_show_says_that_it_was_cut() {
    let long = "a".repeat(MAX_HEADERS_TEXT);
    let url = format!("https://api.example.com/{long}?q={long}");
    let p = preview(
        &url,
        &headers(&[("x-a", "1"), ("x-b", &long), ("x-c", "2")]),
    );
    assert_eq!(p["path"].as_str().unwrap().len(), MAX_PREVIEW_PART);
    assert_eq!(p["truncated"], true);
    assert_eq!(p["query"]["truncated"], true);
    assert_eq!(p["query"]["text"].as_str().unwrap().len(), MAX_QUERY_TEXT);
    assert_eq!(p["headers"][1]["truncated"], true);
    assert_eq!(p["headers"].as_array().unwrap().len(), 2);
    assert_eq!(p["headers_truncated"], true);
    let mut many = HeaderMap::new();
    for _ in 0..=MAX_HEADERS {
        many.append("x-a", "1".parse().unwrap());
    }
    let p = preview("https://api.example.com/", &many);
    assert_eq!(p["headers"].as_array().unwrap().len(), MAX_HEADERS);
    assert_eq!(p["headers_truncated"], true);
}

const JSON: Option<&str> = Some("application/json; charset=utf-8");

/// Only an answer the control plane gave counts: a state this gateway does not know is not one.
#[tokio::test]
async fn the_control_plane_says_how_an_approval_stands() {
    use wiremock::matchers::{body_partial_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let agent = Uuid::now_v7();
    for (code, body, want) in [
        (200, r#"{"state":"waiting"}"#, Some(Status::Waiting)),
        (200, r#"{"state":"approved"}"#, Some(Status::Approved)),
        (200, r#"{"state":"denied"}"#, Some(Status::Denied)),
        (200, r#"{"state":"expired"}"#, Some(Status::Expired)),
        (200, r#"{"state":"later"}"#, None),
        (200, "approved", None),
        (404, "{}", Some(Status::Unknown)),
        (500, r#"{"state":"approved"}"#, None),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/{STATUS_PATH}")))
            .and(body_partial_json(
                serde_json::json!({"agent_id": agent, "approval_id": "apv_abcdefghij1234"}),
            ))
            .respond_with(ResponseTemplate::new(code).set_body_string(body))
            .expect(1)
            .mount(&server)
            .await;
        let base = format!("{}/", server.uri()).parse().unwrap();
        let cp = ControlPlane::new(base, Uuid::from_u128(1), "t".to_owned().into()).unwrap();
        let got = cp.status(agent, "apv_abcdefghij1234").await;
        assert_eq!(got, want, "{code} {body}");
    }
}

/// The server's name goes into an address, so anything else is as good as none.
#[tokio::test]
async fn the_control_plane_says_which_server_a_request_opened() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let long = "a".repeat(33);
    for (body, want) in [
        (serde_json::json!({"state": "approved"}), None),
        (
            serde_json::json!({"state": "approved", "mcp_server": "linear-2"}),
            Some("linear-2"),
        ),
        (
            serde_json::json!({"state": "approved", "mcp_server": "../x"}),
            None,
        ),
        (
            serde_json::json!({"state": "approved", "mcp_server": long}),
            None,
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&body))
            .mount(&server)
            .await;
        let base = format!("{}/", server.uri()).parse().unwrap();
        let cp = ControlPlane::new(base, Uuid::from_u128(1), "t".to_owned().into()).unwrap();
        let opened = cp.opened_server(Uuid::nil(), "acr_abcdefghij1234").await;
        assert_eq!(opened.as_deref(), want, "{body}");
    }
}

/// Answers from a list, then the last one again.
struct Answers(std::sync::Mutex<Vec<Option<Status>>>);

impl ApprovalSource for Answers {
    fn held<'a>(&'a self, _call: HeldCall<'a>) -> HeldFuture<'a> {
        Box::pin(async { None })
    }

    fn status<'a>(
        &'a self,
        _agent_id: Uuid,
        _approval_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Option<Status>> + Send + 'a>> {
        let mut left = self.0.lock().unwrap();
        let next = if left.len() > 1 {
            left.remove(0)
        } else {
            left[0]
        };
        Box::pin(async move { next })
    }
}

async fn waited(answers: &[Option<Status>], id: &str, secs: u64) -> (Option<Status>, u64) {
    let from = tokio::time::Instant::now();
    let source = Answers(std::sync::Mutex::new(answers.to_vec()));
    let s = wait_for(&source, Uuid::now_v7(), id, Duration::from_secs(secs)).await;
    (s, from.elapsed().as_secs())
}

#[tokio::test(start_paused = true)]
async fn an_agent_waits_for_an_answer_and_no_longer_than_the_limit() {
    const ID: &str = "apv_abcdefghij1234";
    const W: Option<Status> = Some(Status::Waiting);
    const YES: Option<Status> = Some(Status::Approved);
    assert_eq!(waited(&[W, YES], ID, 0).await, (W, 0));
    assert_eq!(waited(&[W, W, YES], ID, 50).await, (YES, 5));
    assert_eq!(waited(&[W], ID, 7).await, (W, 7));
    assert_eq!(waited(&[W], ID, 9999).await, (W, MAX_WAIT_SECS));
    // An answer that can't be read: nothing known at first, the last known answer later.
    assert_eq!(waited(&[None], ID, 50).await, (None, 0));
    assert_eq!(waited(&[W, None], ID, 50).await, (W, 2));
    // What is not an approval's id is never asked.
    assert_eq!(
        waited(&[YES], "apv_1/../x", 50).await,
        (Some(Status::Unknown), 0)
    );
}

#[test]
fn a_query_parameter_named_for_a_credential_loses_its_value() {
    let shown = |query: &str| query_preview(query).unwrap().text;
    for name in [
        "X-Goog-Signature",
        "oauth_signature",
        "session_id",
        "client_credential",
        "authorization",
    ] {
        assert_eq!(
            shown(&format!("{name}=plain")),
            format!("{name}={REDACTED}")
        );
    }
    assert_eq!(shown("author=dana&page=2"), "author=dana\npage=2");
}

#[test]
fn a_json_body_is_shown_without_its_credentials() {
    let key = format!("sk_live_{}", "a1".repeat(12));
    let body = serde_json::json!({
        "amount": 4200,
        "to": "dana@acme.test",
        "private": true,
        "customer_id": "cus_12",
        "password": "canary-pass-1",
        "nested": [{ "api_key": { "a": "canary-key-2" }, "note": format!("use {key}") }],
    });
    let p = body_preview(JSON, body.to_string().as_bytes()).unwrap();
    let text = p.text.unwrap();
    for shown in ["4200", "dana@acme.test", "\"private\": true", "cus_12"] {
        assert!(text.contains(shown), "{shown} in {text}");
    }
    for hidden in ["canary-pass-1", "canary-key-2", key.as_str()] {
        assert!(!text.contains(hidden), "{text}");
    }
    assert!(p.redacted && !p.truncated);
    assert_eq!(p.bytes, body.to_string().len() as u64);
}

#[test]
fn a_form_and_a_plain_text_are_shown_without_their_credentials() {
    let form = b"amount=20&client_secret=canary%20form&memo=a%0Ab";
    let p = body_preview(Some("application/x-www-form-urlencoded"), form).unwrap();
    assert_eq!(
        p.text.as_deref(),
        Some("amount=20\nclient_secret=[REDACTED]\nmemo=a b")
    );
    let p = body_preview(None, b"deploy now, token: canary-plain-3").unwrap();
    let text = p.text.unwrap();
    assert!(
        text.starts_with("deploy now") && !text.contains("canary"),
        "{text}"
    );
}

#[test]
fn a_long_body_is_cut_after_its_credentials_are_out_and_a_binary_one_gives_its_size() {
    // The credential starts before the cut and ends after it.
    let lead = "x ".repeat(MAX_BODY_TEXT / 2 - 5);
    let long = format!("{lead}Bearer {}", "c9".repeat(40));
    let p = body_preview(Some("text/plain"), long.as_bytes()).unwrap();
    let text = p.text.unwrap();
    assert!(p.truncated && text.len() <= MAX_BODY_TEXT && !text.contains("c9"));

    let huge = "é".repeat(MAX_BODY_READ);
    let p = body_preview(None, huge.as_bytes()).unwrap();
    assert!(p.truncated && p.text.is_some());
    assert_eq!(p.bytes, huge.len() as u64);

    for (kind, body) in [
        (None, &[0xff, 0xfe, 0x00][..]),
        (None, &b"a\0b"[..]),
        (Some("multipart/form-data; boundary=x"), &b"--x\r\n"[..]),
    ] {
        let p = body_preview(kind, body).unwrap();
        assert_eq!((p.text, p.bytes), (None, body.len() as u64));
    }
    assert_eq!(body_preview(JSON, b""), None);
}

fn text(kind: Option<&str>, body: &str) -> String {
    body_preview(kind, body.as_bytes()).unwrap().text.unwrap()
}

/// The agent writes the body, so nothing in it may read as something else.
#[test]
fn a_body_cannot_hide_or_disguise_what_it_sends() {
    let t = text(
        JSON,
        r#"{"amount":1000000,"amount":1,"to":12345678901234567891}"#,
    );
    assert_eq!(
        t,
        "{\n  \"amount\": 1000000,\n  \"amount\": 1,\n  \"to\": 12345678901234567891\n}"
    );
    for body in ["{\"to\":\"a\u{202e}b\"}", r#"{"to":"a\u202eb"}"#] {
        assert!(text(JSON, body).contains(r"a\u{202e}b"));
    }
    assert_eq!(text(None, "pay\u{200b}ment"), r"pay\u{200b}ment");
    // Decoded controls, which the control plane refuses, are written out too, or the call could never be approved.
    let form = Some("application/x-www-form-urlencoded");
    assert_eq!(text(form, "memo=a%00b%1b"), r"memo=a\u{0}b\u{1b}");
    for (escaped, shown) in [(r"\u007f", r"\u{7f}"), (r"\u0085", r"\u{85}")] {
        assert!(text(JSON, &format!("{{\"m\":\"{escaped}\"}}")).contains(shown));
    }
}

#[test]
fn a_credential_in_a_field_name_or_in_xml_is_not_shown() {
    let [a, b] = ["a1", "b2"].map(|x| format!("sk_live_{}", x.repeat(12)));
    let t = text(JSON, &format!(r#"{{"{a}":{{"n":1}},"{b}":{{"n":2}}}}"#));
    assert!(!t.contains("sk_live_"), "{t}");
    assert!(t.contains("\"n\": 1") && t.contains("\"n\": 2"), "{t}");
    let xml = "<Login><Password>canary-xml</Password></Login>";
    for kind in [
        Some("application/soap+xml"),
        Some("text/xml"),
        Some("text/plain"),
        None,
    ] {
        assert_eq!(body_preview(kind, xml.as_bytes()).unwrap().text, None);
    }
}

#[test]
fn a_very_deep_body_is_shown_as_plain_text() {
    let deep = format!("{}{}", "[".repeat(5000), "]".repeat(5000));
    assert!(text(JSON, &deep).starts_with("[[["));
}

#[test]
fn only_an_approval_id_goes_back() {
    assert_eq!(
        approval_ref(Some("apv_abcdefghij1234".into())).as_deref(),
        Some("apv_abcdefghij1234")
    );
    assert_eq!(approval_ref(Some("mrq_abcdefghij1234".into())), None);
    assert_eq!(approval_ref(Some("apv_abc".into())), None);
    assert_eq!(approval_ref(Some("apv_abcdefghij123!".into())), None);
}

#[test]
fn a_long_preview_part_is_cut_on_a_character() {
    let s = "é".repeat(400);
    let c = cut(&s, MAX_PREVIEW_PART);
    assert!(c.len() <= MAX_PREVIEW_PART);
    assert!(s.starts_with(c));
}
