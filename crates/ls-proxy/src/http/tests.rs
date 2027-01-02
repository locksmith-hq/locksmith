use super::*;

#[test]
fn tokens_are_base62_and_findable() {
    let t = new_token();
    assert!(t.starts_with(TOKEN_PREFIX));
    assert_eq!(t.len(), TOKEN_PREFIX.len() + TOKEN_CHARS);
    assert!(t[4..].bytes().all(|b| b.is_ascii_alphanumeric()));
    assert_ne!(t, new_token());
    assert_eq!(base62(&[0; 32]), "0".repeat(TOKEN_CHARS));
    assert_eq!(base62(&[0xff; 32]).len(), TOKEN_CHARS);
    let mut one = [0u8; 32];
    one[31] = 61;
    assert!(base62(&one).ends_with("0z"));
    let s = format!("Bearer {t}, again {t}; x{t} {t}0 {}", &t[..20]);
    assert_eq!(find_tokens(s.as_bytes()), std::slice::from_ref(&t));
    assert_eq!(shown(&t).len(), SHOWN);
}

#[test]
fn placements_parse_and_print() {
    for (s, p) in [
        ("bearer", Placement::Bearer),
        ("Basic", Placement::Basic),
        ("header:X-Api-Key", Placement::Header("x-api-key".into())),
        ("header:Authorization", Placement::Bearer),
        ("query:api_key", Placement::Query("api_key".into())),
    ] {
        assert_eq!(Placement::parse(s), Ok(p.clone()), "{s}");
        assert_eq!(Placement::parse(&p.to_string()), Ok(p));
    }
    for bad in [
        "",
        "body",
        "header:",
        "header:a b",
        "query:",
        "header:Cookie",
        "header:Proxy-Authorization",
    ] {
        assert!(Placement::parse(bad).is_err(), "{bad}");
    }
    assert_eq!(
        Placement::parse_list("header:apikey, bearer,bearer").unwrap(),
        [Placement::Header("apikey".into()), Placement::Bearer]
    );
}

#[test]
fn host_allowlist() {
    let allow = vec!["api.stripe.com".to_string(), "*.myshopify.com".to_string()];
    for (h, ok) in [
        ("api.stripe.com", true),
        ("API.Stripe.com:443", true),
        ("api.stripe.com:8443", false),
        ("api.stripe.com.evil.example", false),
        ("evil.example", false),
        ("shop.myshopify.com", true),
        ("myshopify.com", false),
        ("x.notmyshopify.com", false),
    ] {
        assert_eq!(host_allowed(&allow, h), ok, "{h}");
    }
    assert!(valid_host_pattern("*.x.com") && !valid_host_pattern("*.com"));
    assert!(!valid_host("a..b") && !valid_host("-a") && !valid_host("a:0") && valid_host("a:1"));
}

/// What a client sent, and what it was told while it was sending.
struct Client(std::io::Cursor<Vec<u8>>, Vec<u8>);
impl Read for Client {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.0.read(b)
    }
}
impl Write for Client {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.1.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_whole_request_is_read_and_an_unclear_or_large_one_refused() {
    let read = |raw: &str| {
        let mut c = Client(std::io::Cursor::new(raw.into()), Vec::new());
        read_request(&mut c, 8).unwrap()
    };
    let body = |raw: &str| read(raw).map(|r| r.body);
    assert_eq!(body("GET /a?b HTTP/1.1\r\n\r\n"), Ok(vec![]));
    let post = |h: &str| body(&format!("POST / HTTP/1.1\r\n{h}"));
    assert_eq!(post("Content-Length: 2\r\n\r\nhi"), Ok(b"hi".to_vec()));
    let chunked = "Transfer-Encoding: chunked\r\n";
    assert_eq!(
        post(&format!("{chunked}\r\n2\r\nhi\r\n0\r\n\r\n")),
        Ok(b"hi".to_vec())
    );
    assert_eq!(
        post(&format!("{chunked}\r\n9\r\n123456789\r\n0\r\n\r\n")),
        Err(413)
    );
    assert_eq!(post("Content-Length: 9\r\n\r\n123456789"), Err(413));
    assert_eq!(post("Content-Length: 5\r\n\r\nhi"), Err(400));
    assert_eq!(post("Content-Length: x\r\n\r\n"), Err(400));
    assert_eq!(
        post(&format!("Content-Length: 2\r\n{chunked}\r\nhi")),
        Err(400)
    );
    assert_eq!(post("Transfer-Encoding: gzip\r\n\r\nhi"), Err(400));
}

#[test]
fn routes() {
    assert_eq!(
        parse_route("/h/API.stripe.com/v1/charges?limit=3"),
        Some(("api.stripe.com".into(), "/v1/charges?limit=3".into()))
    );
    assert_eq!(
        parse_route("/h/x.test"),
        Some(("x.test".into(), "/".into()))
    );
    assert_eq!(
        parse_route("/h/x.test?a=1"),
        Some(("x.test".into(), "/?a=1".into()))
    );
    for bad in ["/x/y", "/h/", "/h/a b/x", "/h/a@b/x", "/h/x.test/\x01"] {
        assert!(parse_route(bad).is_none(), "{bad}");
    }
}

fn head(headers: &[(&str, &str)]) -> Head {
    Head {
        method: "POST".into(),
        path: "/".into(),
        headers: headers
            .iter()
            .map(|(n, v)| (n.to_string(), v.as_bytes().to_vec()))
            .collect(),
    }
}

#[test]
fn swap_only_in_placement() {
    let t = new_token();
    let secret = b"real secret/+=value";
    let basic = STANDARD.encode(format!("{t}:"));
    let h = head(&[
        ("Authorization", &format!("Basic {basic}")),
        ("X-Api-Key", &format!("Token {t}")),
        ("X-Other", &t),
        ("Host", "127.0.0.1"),
        ("Connection", "close, X-Drop"),
        ("X-Drop", "1"),
        ("Accept-Encoding", "identity"),
    ]);
    let path = format!("/v1/x?key={t}&other={t}");
    let found: Vec<Placement> = locate(&h, &path).into_iter().map(|(_, p)| p).collect();
    assert_eq!(
        found,
        [
            Placement::Basic,
            Placement::Header("x-api-key".into()),
            Placement::Header("x-other".into()),
            Placement::Query("key".into()),
            Placement::Query("other".into()),
        ]
    );
    let places = [
        Placement::Basic,
        Placement::Header("x-api-key".into()),
        Placement::Query("key".into()),
    ];
    let out = upstream_head(&h, "api.x.test", &path, &t, secret, &places, false);
    let s = String::from_utf8_lossy(&out);
    let want_basic = STANDARD.encode(b"real secret/+=value:");
    assert!(
        s.starts_with("POST /v1/x?key=real%20secret%2F%2B%3Dvalue&other="),
        "{s}"
    );
    assert!(
        s.contains(&format!("Authorization: Basic {want_basic}\r\n")),
        "{s}"
    );
    assert!(
        s.contains("X-Api-Key: Token real secret/+=value\r\n"),
        "{s}"
    );
    assert!(s.contains(&format!("X-Other: {t}\r\n")), "{s}");
    assert!(
        s.contains("Host: api.x.test\r\n") && !s.contains("127.0.0.1"),
        "{s}"
    );
    assert!(!s.contains("X-Drop") && !s.contains("identity"), "{s}");
    // Not a placement: nothing swapped.
    let out = upstream_head(
        &h,
        "api.x.test",
        &path,
        &t,
        secret,
        &[Placement::Bearer],
        false,
    );
    assert!(!contains(&out, b"real secret"));
}

#[test]
fn check_rules() {
    let hosts = vec!["api.x.test".to_string()];
    let pl = [Placement::Bearer];
    assert!(check(&hosts, &pl, "api.x.test", &[Placement::Bearer]).is_ok());
    assert_eq!(
        check(&hosts, &pl, "evil.example", &[Placement::Bearer])
            .unwrap_err()
            .0,
        "http_host_not_allowed"
    );
    assert_eq!(
        check(&hosts, &pl, "api.x.test", &[Placement::Query("k".into())])
            .unwrap_err()
            .0,
        "http_wrong_placement"
    );
}
