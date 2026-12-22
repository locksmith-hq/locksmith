use super::*;

fn input(links: bool, domains: &[&str]) -> McpUserInput {
    McpUserInput {
        forms: true,
        links,
        link_domains: domains.iter().map(|d| (*d).to_owned()).collect(),
        dynamic_skills: false,
    }
}

fn caps(v: Value) -> ClientCapabilities {
    serde_json::from_value(v).unwrap()
}

fn result(requests: Value, state: Option<&str>) -> InputRequiredResult {
    let mut v = json!({ "resultType": "input_required", "inputRequests": requests });
    if let Some(s) = state {
        v["requestState"] = s.into();
    }
    serde_json::from_value(v).unwrap()
}

fn form(fields: Value) -> Value {
    json!({ "method": "elicitation/create", "params": {
        "mode": "form", "message": "Which repository?",
        "requestedSchema": { "type": "object", "properties": fields },
    }})
}

fn link(url: &str) -> Value {
    json!({ "method": "elicitation/create", "params": {
        "mode": "url", "message": "Sign in", "url": url, "elicitationId": "",
    }})
}

const BOTH: Modes = Modes {
    form: true,
    url: true,
};

#[test]
fn modes_follow_the_client_and_the_settings() {
    assert_eq!(Modes::of_client(None), Modes::default());
    assert_eq!(Modes::of_client(Some(&caps(json!({})))), Modes::default());
    // An elicitation object naming no mode is form mode.
    assert_eq!(
        Modes::of_client(Some(&caps(json!({ "elicitation": {} })))),
        Modes {
            form: true,
            url: false
        }
    );
    let both = Modes::of_client(Some(&caps(
        json!({ "elicitation": { "form": {}, "url": {} } }),
    )));
    assert_eq!(both, BOTH);
    // Links need the setting and at least one host.
    assert_eq!(
        both.narrowed(&input(false, &["a.example.com"])),
        Modes {
            form: true,
            url: false
        }
    );
    assert_eq!(
        both.narrowed(&input(true, &[])),
        Modes {
            form: true,
            url: false
        }
    );
    assert_eq!(both.narrowed(&input(true, &["a.example.com"])), BOTH);
    let none = McpUserInput {
        forms: false,
        ..McpUserInput::default()
    };
    assert!(!both.narrowed(&none).any());
    // What the upstream is told.
    let declared = serde_json::to_value(BOTH.capabilities()).unwrap();
    assert_eq!(
        declared,
        json!({ "elicitation": { "form": {}, "url": {} } })
    );
    assert_eq!(
        serde_json::to_value(Modes::default().capabilities()).unwrap(),
        json!({})
    );
}

#[test]
fn domain_patterns_and_links() {
    for ok in ["docs.example.com", "*.example.com", "a-b.example.io"] {
        assert!(valid_domain_pattern(ok), "{ok}");
    }
    for bad in [
        "",
        "example",
        "https://example.com",
        "Example.com",
        "xn--bcher-kva.example",
        "a.example.com:443",
        "*.",
        "-a.example.com",
        "*.com",
        "*.co.uk",
        "*.github.io",
    ] {
        assert!(!valid_domain_pattern(bad), "{bad}");
    }
    let list = vec!["docs.example.com".to_owned(), "*.vendor.io".to_owned()];
    assert!(host_allowed("docs.example.com", &list));
    assert!(!host_allowed("evil.docs.example.com", &list));
    assert!(host_allowed("eu.vendor.io", &list));
    assert!(!host_allowed("vendor.io", &list));
    assert!(!host_allowed("evilvendor.io", &list));

    assert_eq!(
        link_host("https://Docs.Example.com/x?y=1").as_deref(),
        Some("docs.example.com")
    );
    assert!(link_host("http://docs.example.com/").is_none());
    assert!(link_host("https://user:pw@docs.example.com/").is_none());
    assert!(link_host("https://xn--bcher-kva.example/").is_none());
    assert!(
        link_host(&format!(
            "https://docs.example.com/{}",
            "a".repeat(MAX_LINK_BYTES)
        ))
        .is_none()
    );
}

#[test]
fn a_form_passes_and_says_what_it_asked() {
    let r = result(
        json!({ "q": form(json!({ "repo": { "type": "string", "title": "Repository" }, "count": { "type": "integer" } })) }),
        Some("up"),
    );
    let (asked, summary) = screen(&r, BOTH, &input(false, &[]), 0).unwrap();
    assert_eq!(summary.forms, 1);
    assert_eq!(summary.fields, 2);
    let Asked::Form { fields } = &asked["q"] else {
        panic!("a form")
    };
    assert_eq!(fields["repo"], FieldType::String);
    assert_eq!(fields["count"], FieldType::Integer);
}

#[test]
fn a_form_asking_for_a_secret_is_refused() {
    for field in [
        json!({ "password": { "type": "string" } }),
        json!({ "x": { "type": "string", "title": "Your API key" } }),
        json!({ "x": { "type": "string", "description": "Paste the access_token" } }),
        json!({ "cvv": { "type": "string" } }),
    ] {
        let r = result(json!({ "q": form(field.clone()) }), None);
        assert_eq!(
            screen(&r, BOTH, &input(false, &[]), 0).unwrap_err(),
            ElicitError::SecretField,
            "{field}"
        );
    }
}

#[test]
fn links_need_the_setting_and_a_listed_host() {
    let r = result(json!({ "l": link("https://auth.vendor.io/start") }), None);
    assert_eq!(
        screen(&r, BOTH, &input(false, &[]), 0).unwrap_err(),
        ElicitError::ModeNotAllowed
    );
    let modes = BOTH.narrowed(&input(true, &["docs.example.com"]));
    assert_eq!(
        screen(&r, modes, &input(true, &["docs.example.com"]), 0).unwrap_err(),
        ElicitError::LinkRefused
    );
    let settings = input(true, &["*.vendor.io"]);
    let (asked, summary) = screen(&r, BOTH.narrowed(&settings), &settings, 0).unwrap();
    assert_eq!(asked["l"], Asked::Link);
    assert_eq!(summary.link_hosts, vec!["auth.vendor.io".to_owned()]);
    let plain = result(json!({ "l": link("http://auth.vendor.io/start") }), None);
    assert_eq!(
        screen(&plain, BOTH, &settings, 0).unwrap_err(),
        ElicitError::LinkRefused
    );
}

#[test]
fn a_client_without_forms_gets_no_form() {
    let r = result(
        json!({ "q": form(json!({ "repo": { "type": "string" } })) }),
        None,
    );
    assert_eq!(
        screen(
            &r,
            Modes {
                form: false,
                url: true
            },
            &input(false, &[]),
            0
        )
        .unwrap_err(),
        ElicitError::ModeNotAllowed
    );
}

#[test]
fn limits_hold() {
    let five: serde_json::Map<String, Value> = (0..5)
        .map(|i| (format!("q{i}"), form(json!({ "a": { "type": "string" } }))))
        .collect();
    let r = result(Value::Object(five), None);
    assert_eq!(
        screen(&r, BOTH, &input(false, &[]), 0).unwrap_err(),
        ElicitError::TooLarge
    );
    // Ten over the whole call.
    let one = result(
        json!({ "q": form(json!({ "a": { "type": "string" } })) }),
        None,
    );
    assert!(screen(&one, BOTH, &input(false, &[]), 9).is_ok());
    assert_eq!(
        screen(&one, BOTH, &input(false, &[]), 10).unwrap_err(),
        ElicitError::TooLarge
    );
    // 64 fields.
    let many: serde_json::Map<String, Value> = (0..65)
        .map(|i| (format!("f{i}"), json!({ "type": "string" })))
        .collect();
    let r = result(json!({ "q": form(Value::Object(many)) }), None);
    assert_eq!(
        screen(&r, BOTH, &input(false, &[]), 0).unwrap_err(),
        ElicitError::TooLarge
    );
    // A long message.
    let mut long = form(json!({ "a": { "type": "string" } }));
    long["params"]["message"] = "x".repeat(MAX_MESSAGE_CHARS + 1).into();
    let r = result(json!({ "q": long }), None);
    assert_eq!(
        screen(&r, BOTH, &input(false, &[]), 0).unwrap_err(),
        ElicitError::TooLarge
    );
}

#[test]
fn sampling_and_roots_are_refused() {
    #[allow(deprecated)]
    let r = result(json!({ "s": { "method": "roots/list" } }), None);
    assert_eq!(
        screen(&r, BOTH, &input(false, &[]), 0).unwrap_err(),
        ElicitError::UnsupportedRequest
    );
}

fn asked_form() -> BTreeMap<String, Asked> {
    BTreeMap::from([(
        "q".to_owned(),
        Asked::Form {
            fields: BTreeMap::from([
                ("repo".to_owned(), FieldType::String),
                ("ok".to_owned(), FieldType::Boolean),
                ("tags".to_owned(), FieldType::Strings),
            ]),
        },
    )])
}

fn answers(v: Value) -> InputResponses {
    serde_json::from_value(v).unwrap()
}

#[test]
fn answers_are_checked_against_the_questions() {
    let asked = asked_form();
    let no_secret = |_: &[u8]| false;
    let good = answers(
        json!({ "q": { "action": "accept", "content": { "repo": "a/b", "ok": true, "tags": ["x"] } } }),
    );
    assert_eq!(
        check_answers(Some(&good), &asked, no_secret)
            .unwrap()
            .action(),
        "accept"
    );
    let declined = answers(json!({ "q": { "action": "decline" } }));
    assert_eq!(
        check_answers(Some(&declined), &asked, no_secret)
            .unwrap()
            .action(),
        "decline"
    );
    for bad in [
        json!({}),
        json!({ "other": { "action": "accept" } }),
        json!({ "q": { "action": "maybe" } }),
        json!({ "q": { "action": "accept", "content": { "repo": 1 } } }),
        json!({ "q": { "action": "accept", "content": { "extra": "x" } } }),
        json!({ "q": { "action": "accept", "content": { "tags": [1] } } }),
    ] {
        assert_eq!(
            check_answers(Some(&answers(bad.clone())), &asked, no_secret).unwrap_err(),
            ElicitError::BadAnswer,
            "{bad}"
        );
    }
    assert_eq!(
        check_answers(None, &asked, no_secret).unwrap_err(),
        ElicitError::BadAnswer
    );
    // The stored secret in any answer.
    let leaked =
        answers(json!({ "q": { "action": "accept", "content": { "repo": "hunter2-hunter2" } } }));
    let finds = |raw: &[u8]| raw.windows(15).any(|w| w == b"hunter2-hunter2");
    assert_eq!(
        check_answers(Some(&leaked), &asked, finds).unwrap_err(),
        ElicitError::SecretInAnswer
    );
    // Nothing asked (a state-only round): no answers expected.
    assert!(check_answers(None, &BTreeMap::new(), no_secret).is_ok());
}

fn state() -> State {
    State {
        org: "org".into(),
        agent: "agent".into(),
        upstream: "github".into(),
        tool: "create_issue".into(),
        args: "ab".repeat(32),
        rule: None,
        round: 1,
        asked_total: 1,
        asked: asked_form(),
        upstream_state: Some("up-state".into()),
        own: None,
        expires: expiry(OffsetDateTime::now_utc()),
    }
}

fn binding(s: &State) -> Binding<'_> {
    Binding {
        org: &s.org,
        agent: &s.agent,
        upstream: &s.upstream,
        tool: &s.tool,
        args: &s.args,
    }
}

#[test]
fn the_state_opens_only_for_its_own_call() {
    let sealer = Sealer::new(&[7u8; 32]);
    let s = state();
    let sealed = sealer.seal(&s).unwrap();
    assert!(sealed.starts_with(STATE_PREFIX));
    assert!(
        !sealed.contains("up-state"),
        "the upstream's state is not readable"
    );
    let now = OffsetDateTime::now_utc();
    assert_eq!(sealer.open(&sealed, binding(&s), now).unwrap(), s);
    // Another instance with the same material opens it.
    assert!(
        Sealer::new(&[7u8; 32])
            .open(&sealed, binding(&s), now)
            .is_ok()
    );
    // Another key, another agent, other arguments, a changed byte, expired, not ours.
    assert!(
        Sealer::new(&[8u8; 32])
            .open(&sealed, binding(&s), now)
            .is_err()
    );
    let other_agent = Binding {
        agent: "other",
        ..binding(&s)
    };
    assert_eq!(
        sealer.open(&sealed, other_agent, now).unwrap_err(),
        ElicitError::BadState
    );
    let other_args = Binding {
        args: "cd",
        ..binding(&s)
    };
    assert!(sealer.open(&sealed, other_args, now).is_err());
    let other_upstream = Binding {
        upstream: "linear",
        ..binding(&s)
    };
    assert!(sealer.open(&sealed, other_upstream, now).is_err());
    let mut tampered = sealed.clone().into_bytes();
    let i = tampered.len() - 3;
    tampered[i] = if tampered[i] == b'A' { b'B' } else { b'A' };
    assert!(
        sealer
            .open(&String::from_utf8(tampered).unwrap(), binding(&s), now)
            .is_err()
    );
    let later = now + time::Duration::minutes(6);
    assert!(sealer.open(&sealed, binding(&s), later).is_err());
    assert!(sealer.open("up-state", binding(&s), now).is_err());
}

#[test]
fn own_links_and_console_routes() {
    let e = Elicitation::new(
        Sealer::ephemeral(),
        Url::parse("https://console.example.com/").ok(),
    );
    let link = e.console_link("access/mcp-requests?request=mrq_1").unwrap();
    assert_eq!(
        link,
        "https://console.example.com/#/access/mcp-requests?request=mrq_1"
    );
    let r = own_link("Approve it", &link, "lsg1.x".into()).unwrap();
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["resultType"], "input_required");
    assert_eq!(v["inputRequests"]["locksmith"]["params"]["mode"], "url");
    assert_eq!(v["inputRequests"]["locksmith"]["params"]["url"], link);
    assert_eq!(v["requestState"], "lsg1.x");
    // No console address: no link.
    assert!(Elicitation::ephemeral().console_link("x").is_none());
    // An http console is not linked (links are https only).
    let plain = Elicitation::new(
        Sealer::ephemeral(),
        Url::parse("http://localhost:5173").ok(),
    );
    assert!(plain.console_link("x").is_none());
}

#[test]
fn rewrap_keeps_the_result_under_the_limit() {
    let r = result(
        json!({ "q": form(json!({ "a": { "type": "string" } })) }),
        Some("up"),
    );
    let v = serde_json::to_value(rewrap(r.clone(), "lsg1.abc".into()).unwrap()).unwrap();
    assert_eq!(v["requestState"], "lsg1.abc");
    assert_eq!(
        rewrap(r, "x".repeat(MAX_RESULT_BYTES)).unwrap_err(),
        ElicitError::TooLarge
    );
}
