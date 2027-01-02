use super::*;

#[test]
fn a_preview_is_a_method_a_host_and_a_path() {
    let p = |m: &str, h: &str, path: &str| CallPreview {
        method: m.into(),
        host: h.into(),
        path: path.into(),
        action: None,
        truncated: false,
        query: None,
        headers: Vec::new(),
        headers_truncated: false,
        body: None,
    };
    assert!(p("DELETE", "api.github.com", "/repos/x").check().is_ok());
    assert!(p("delete", "api.github.com", "/repos/x").check().is_err());
    assert!(p("GET", "api.github.com", "/x?token=1").check().is_err());
    assert!(p("GET", "", "/").check().is_err());
    assert!(p("GET", "h", "relative").check().is_err());
    let with = |text: &str| CallPreview {
        body: Some(CallBody {
            text: Some(text.into()),
            bytes: 9,
            truncated: false,
            redacted: false,
        }),
        ..p("POST", "h", "/")
    };
    assert!(with("{\n\t\"a\": 1\n}").check().is_ok());
    assert!(with("a\u{0}").check().is_err());
    assert!(with(&"a".repeat(MAX_BODY_TEXT + 1)).check().is_err());
    let query = |text: &str| CallPreview {
        query: Some(CallQuery {
            text: text.into(),
            truncated: false,
            redacted: false,
        }),
        ..p("GET", "h", "/")
    };
    assert!(query("all=true\nn=1").check().is_ok());
    assert!(query("a\u{0}").check().is_err());
    assert!(query(&"a".repeat(MAX_QUERY_TEXT + 1)).check().is_err());
    let headers = |n: usize, value: &str| CallPreview {
        headers: vec![
            CallHeader {
                name: "x-a".into(),
                text: value.into(),
                truncated: false,
            };
            n
        ],
        ..p("GET", "h", "/")
    };
    assert!(headers(MAX_HEADERS, "1").check().is_ok());
    assert!(headers(MAX_HEADERS + 1, "1").check().is_err());
    assert!(
        headers(2, &"a".repeat(MAX_HEADERS_TEXT / 2))
            .check()
            .is_err()
    );
    assert!(headers(1, "a\u{0}").check().is_err());
    // What a call says is in no debug output.
    for said in [
        with("canary-body"),
        query("canary=1"),
        headers(1, "canary-header"),
    ] {
        assert!(!format!("{said:?}").contains("canary"));
    }
}

#[test]
fn an_approval_opened_before_headers_were_kept_still_shows_its_body() {
    let old = Kept::read(r#"{"text": "a=1", "bytes": 3, "truncated": false, "redacted": false}"#);
    assert_eq!(old.body.and_then(|b| b.text).as_deref(), Some("a=1"));
    assert!(old.query.is_none() && old.headers.is_empty());
}

#[test]
fn only_a_lowercase_sha256_and_a_visible_operation_are_taken() {
    assert!(sha_ok(&"0f".repeat(32)));
    assert!(!sha_ok(&"0F".repeat(32)));
    assert!(operation_ok("op-1"));
    assert!(!operation_ok("op 1"));
    assert!(!operation_ok(&"a".repeat(129)));
}
