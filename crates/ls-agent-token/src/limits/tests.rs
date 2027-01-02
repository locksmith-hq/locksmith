use super::*;

fn doc(json: serde_json::Value) -> Limits {
    let l: Limits = serde_json::from_value(json).unwrap();
    l.validate().unwrap();
    l
}

fn call<'a>(method: &'a str, host: &'a str, path: &'a str) -> Call<'a> {
    Call { method, host, path }
}

#[test]
fn a_rule_and_a_call_meet_however_each_is_written() {
    for (rule, paths) in [
        (
            "/caf\u{e9}/*",
            vec!["/caf%C3%A9/x", "/caf%c3%a9", "/CAF%C3%89/x"],
        ),
        ("/caf%c3%a9/*", vec!["/caf%C3%A9/x", "/caf\u{e9}/x"]),
        ("/caf\u{e9}", vec!["/caf%C3%A9", "/caf%C3%89/"]),
        ("/v1/@me/*", vec!["/v1/@me/1", "/v1/%40me/1"]),
        ("/v1/%40me/*", vec!["/v1/@me/1", "/v1/%40me"]),
        ("/x+y/*", vec!["/x%2By/1", "/x%2by/1", "/x+y/1"]),
        (
            "/v1/x:destroy",
            vec!["/v1/x:destroy", "/v1/x%3Adestroy", "/v1/%78%3adestroy"],
        ),
        ("/v1/x%3Adestroy", vec!["/v1/x:destroy"]),
        ("/a%20b/*", vec!["/a%20b/c"]),
        ("/v1/%61dmin/*", vec!["/v1/admin/x"]),
        ("/v1/.*", vec!["/v1/.env"]),
        ("/v1/%FF*", vec!["/v1/%ff1"]),
    ] {
        let l = doc(serde_json::json!({"v": 1, "rules": [
            {"paths": [rule], "effect": "deny"},
            {"effect": "allow"},
        ]}));
        for path in paths {
            assert_eq!(
                l.decide(call("GET", "h.example.com", path)),
                Decision::Deny { rule: Some(0) },
                "{rule} {path}"
            );
        }
        for path in ["/", "/v1/other", "/cafe/x", "/x%20y/1", "/v1/x%3Fdestroy"] {
            assert_eq!(
                l.decide(call("GET", "h.example.com", path)),
                Decision::Allow {
                    rule: 1,
                    rate: None
                },
                "{rule} {path}"
            );
        }
    }
}

#[test]
fn a_path_no_call_can_have_is_refused_in_a_rule() {
    for bad in [
        "/a%", "/a%2*", "/a%zz/*", "/a%2Fb", "/a%5cb/*", "/a\\b", "/a%25", "/a/../b", "/a/./*",
        "/a%00*", "/a?b=1", "/a?b=*", "/a#b*",
    ] {
        let l: Limits = serde_json::from_value(serde_json::json!({"v": 1, "rules": [
            {"paths": [bad], "effect": "deny"},
        ]}))
        .unwrap();
        assert!(l.validate().is_err(), "{bad}");
    }
}

#[test]
fn a_stored_rule_that_can_no_longer_be_saved_still_protects() {
    for (rule, path) in [
        ("/files/%2*", "/files/%20x"),
        ("/files/%2*", "/files/+x"),
        ("/files/%*", "/files/%C3%A9"),
        ("/files?x=1", "/files"),
        ("/files#x", "/files/"),
    ] {
        for effect in ["deny", "approve"] {
            let l = limits(serde_json::json!({"v": 1, "rules": [
                {"paths": [rule], "effect": effect},
                {"effect": "allow"},
            ]}));
            assert!(l.validate().is_err(), "{rule}");
            assert!(
                !matches!(
                    l.decide(call("GET", "h.example.com", path)),
                    Decision::Allow { .. }
                ),
                "{effect} {rule} {path}"
            );
        }
    }
    // What such a rule allows grows by nothing.
    let l = limits(serde_json::json!({"v": 1, "rules": [
        {"paths": ["/files/%2*"], "effect": "allow"},
    ]}));
    assert_eq!(
        l.decide(call("GET", "h.example.com", "/files/x")),
        Decision::Deny { rule: None }
    );
}

#[test]
fn a_path_parameter_never_passes_a_deny_or_an_approval() {
    let l = doc(serde_json::json!({"v": 1, "rules": [
        {"paths": ["/admin/*"], "effect": "deny"},
        {"paths": ["/v1/refunds"], "effect": "approve"},
        {"effect": "allow"},
    ]}));
    for path in [
        "/admin;x=1/x",
        "/admin;/x",
        "/;a/admin/x",
        "/admin%3Bx=1/x",
        "/admin%3bx/x",
        "/Admin;x/x;y",
        "/admin;x",
    ] {
        assert_eq!(
            l.decide(call("GET", "h.example.com", path)),
            Decision::Deny { rule: Some(0) },
            "{path}"
        );
    }
    for path in ["/v1/x/..;/refunds", "/v1/.;a/x", "/v1/..%3B/admin/x"] {
        assert_eq!(
            l.decide(call("GET", "h.example.com", path)),
            Decision::Deny { rule: None },
            "{path}"
        );
    }
    assert_eq!(
        l.decide(call("POST", "h.example.com", "/v1/refunds;a=b")),
        Decision::Approve { rule: 1 }
    );
    // An ordinary use of them still goes through, and one after `?` is no path parameter.
    for path in ["/v1/maps;zoom=3/tiles", "/v1/charges?next=/admin;x/x"] {
        assert_eq!(
            l.decide(call("GET", "h.example.com", path)),
            Decision::Allow {
                rule: 2,
                rate: None
            },
            "{path}"
        );
    }
}

#[test]
fn a_path_parameter_never_passes_a_rate() {
    let rate = |max, per| Rate { max, per };
    let l = doc(serde_json::json!({"v": 1, "rules": [
        {"paths": ["/v1/charges"], "effect": "allow", "rate": {"max": 1, "per": "hour"}},
        {"paths": ["/v1/*"], "effect": "allow", "rate": {"max": 9, "per": "minute"}},
        {"effect": "allow"},
    ]}));
    let rates = |path| match decide_all([&l], call("POST", "h.example.com", path)) {
        Combined::Allow { rates } => rates,
        other => panic!("{path}: {other:?}"),
    };
    let (charges, v1) = ((0, 0, rate(1, Per::Hour)), (0, 1, rate(9, Per::Minute)));
    assert_eq!(rates("/v1/charges"), [charges]);
    // The rates of both readings count, and one that both share counts the call once.
    assert_eq!(rates("/v1/charges;x=1"), [v1, charges]);
    assert_eq!(rates("/v1/other;x=1"), [v1]);
    // Also when the path as it is written has none.
    assert_eq!(rates("/v1;x=1/charges"), [charges]);
    assert_eq!(rates("/v2;x=1"), []);
}

#[test]
fn a_path_parameter_widens_no_allow_rule() {
    let l = doc(serde_json::json!({"v": 1, "rules": [
        {"paths": ["/v1/status"], "effect": "allow"},
    ]}));
    assert_eq!(
        l.decide(call("GET", "h.example.com", "/v1/status;admin")),
        Decision::Deny { rule: None }
    );
    // A rule may name one itself.
    let named = doc(serde_json::json!({"v": 1, "rules": [
        {"paths": ["/v1/a;b"], "effect": "deny"},
        {"effect": "allow"},
    ]}));
    assert_eq!(
        named.decide(call("GET", "h.example.com", "/v1/a;b")),
        Decision::Deny { rule: Some(0) }
    );
}

#[test]
fn the_first_matching_rule_decides_and_no_match_denies() {
    let l = doc(serde_json::json!({"v": 1, "rules": [
        {"methods": ["GET"], "paths": ["/v1/charges*"], "effect": "allow", "rate": {"max": 120, "per": "minute"}},
        {"methods": ["POST"], "paths": ["/v1/refunds"], "effect": "approve"},
        {"hosts": ["*.example.com"], "effect": "deny"},
    ]}));
    assert_eq!(
        l.decide(call("GET", "api.stripe.com", "/v1/charges/ch_1")),
        Decision::Allow {
            rule: 0,
            rate: Some(Rate {
                max: 120,
                per: Per::Minute
            })
        }
    );
    assert_eq!(
        l.decide(call("post", "api.stripe.com", "/v1/refunds")),
        Decision::Approve { rule: 1 }
    );
    assert_eq!(
        l.decide(call("GET", "a.example.com", "/x")),
        Decision::Deny { rule: Some(2) }
    );
    assert_eq!(
        l.decide(call("POST", "api.stripe.com", "/v1/refunds/x")),
        Decision::Deny { rule: None }
    );
    assert_eq!(
        doc(serde_json::json!({"v": 1, "rules": []})).decide(call("DELETE", "h", "/")),
        Decision::Allow {
            rule: 0,
            rate: None
        }
    );
}

#[test]
fn a_route_written_another_way_still_meets_its_deny_or_approve_rule() {
    let l = doc(serde_json::json!({"v": 1, "rules": [
        {"methods": ["POST"], "paths": ["/v1/refunds"], "effect": "approve"},
        {"paths": ["/admin/*"], "effect": "deny"},
        {"effect": "allow"},
    ]}));
    for p in [
        "/v1/refunds",
        "/v1/%72efunds",
        "/v1/%52EFUNDS",
        "/v1/refunds/",
        "//v1/refunds",
        "/v1//refunds",
        "/V1/Refunds",
        "/v1/refunds?x=1",
    ] {
        assert_eq!(
            l.decide(call("POST", "api.stripe.com", p)),
            Decision::Approve { rule: 0 },
            "{p}"
        );
    }
    for p in [
        "/admin",
        "/admin/",
        "/ADMIN/users",
        "//admin/x",
        "/%61dmin/x",
    ] {
        assert_eq!(
            l.decide(call("GET", "h", p)),
            Decision::Deny { rule: Some(1) },
            "{p}"
        );
    }
    // A path that can't be put in one form safely is denied, whatever the rules say.
    for p in [
        "/v1%2Frefunds",
        "/v1/%2frefunds",
        "/v1/./refunds",
        "/x/../v1/refunds",
        "/v1/refunds%",
        "/v1/re%zzfunds",
        "/v1\\refunds",
        "/v1/%25",
    ] {
        assert_eq!(
            l.decide(call("POST", "h", p)),
            Decision::Deny { rule: None },
            "{p}"
        );
    }
    // Other paths are untouched by the approve rule.
    assert_eq!(
        l.decide(call("POST", "h", "/v1/refundsx")),
        Decision::Allow {
            rule: 2,
            rate: None
        }
    );
}

#[test]
fn hosts_match_by_name_or_subdomain_only() {
    assert!(host_matches("api.stripe.com", "API.stripe.com."));
    assert!(host_matches("*.stripe.com", "api.stripe.com"));
    assert!(!host_matches("*.stripe.com", "stripe.com"));
    assert!(!host_matches("*.stripe.com", "evilstripe.com"));
    assert!(!host_matches("api.stripe.com", "api.stripe.com.evil.io"));
}

#[test]
fn only_closed_patterns_are_accepted() {
    for bad in [
        serde_json::json!({"v": 2, "rules": []}),
        serde_json::json!({"v": 1, "rules": [{"methods": ["TRACE"], "effect": "allow"}]}),
        serde_json::json!({"v": 1, "rules": [{"hosts": ["API.example.com"], "effect": "allow"}]}),
        serde_json::json!({"v": 1, "rules": [{"hosts": ["a.*.com"], "effect": "allow"}]}),
        serde_json::json!({"v": 1, "rules": [{"paths": ["v1/x"], "effect": "allow"}]}),
        serde_json::json!({"v": 1, "rules": [{"paths": ["/a*/b"], "effect": "allow"}]}),
        serde_json::json!({"v": 1, "rules": [{"effect": "deny", "rate": {"max": 1, "per": "second"}}]}),
        serde_json::json!({"v": 1, "rules": [{"effect": "allow", "rate": {"max": 0, "per": "second"}}]}),
    ] {
        let l: Limits = serde_json::from_value(bad.clone()).unwrap();
        assert!(l.validate().is_err(), "{bad}");
    }
    assert!(
        serde_json::from_value::<Limits>(
            serde_json::json!({"v": 1, "rules": [{"effect": "maybe"}]})
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<Limits>(serde_json::json!({"v": 1, "rules": [], "x": 1})).is_err()
    );
}

#[test]
fn every_document_must_allow_and_the_strictest_wins() {
    let only_get =
        doc(serde_json::json!({"v": 1, "rules": [{"methods": ["GET"], "effect": "allow"}]}));
    let approve_all = doc(serde_json::json!({"v": 1, "rules": [{"effect": "approve"}]}));
    let rated = doc(
        serde_json::json!({"v": 1, "rules": [{"effect": "allow", "rate": {"max": 5, "per": "second"}}]}),
    );
    let get = call("GET", "h", "/");
    assert_eq!(
        decide_all([&only_get, &approve_all], get),
        Combined::Approve { doc: 1, rule: 0 }
    );
    assert_eq!(
        decide_all([&only_get, &approve_all], call("PUT", "h", "/")),
        Combined::Deny
    );
    assert_eq!(
        decide_all([&only_get, &rated], get),
        Combined::Allow {
            rates: vec![(
                1,
                0,
                Rate {
                    max: 5,
                    per: Per::Second
                }
            )]
        }
    );
}

/// A document as it was sent, checked or not.
fn limits(json: serde_json::Value) -> Limits {
    serde_json::from_value(json).unwrap()
}

#[test]
fn version_2_answers_for_each_kind_of_access() {
    let v2 = |git: &str, databases: &str, cloud: &str, mcp: &str| {
        doc(
            serde_json::json!({"v": 2, "rules": [], "git": git, "databases": databases, "cloud": cloud, "mcp": mcp}),
        )
    };
    let open = v2("allow", "allow", "allow", "rules");
    assert_eq!(open.validate(), Ok(()));
    assert!(open.is_open() && !open.asks());
    let some = v2("approve_delete", "approve", "deny", "deny");
    assert!(!some.is_open() && some.asks());
    assert_eq!(some.git(), GitAccess::ApproveDelete);
    assert_eq!(some.databases(), Effect::Approve);
    assert_eq!(some.cloud(), Effect::Deny);
    assert_eq!(some.mcp(), McpAccess::Deny);
    for one in [
        v2("approve_push", "allow", "allow", "rules"),
        v2("allow", "allow", "approve", "rules"),
    ] {
        assert!(one.asks());
    }
    assert!(!v2("deny", "deny", "deny", "deny").asks());
    // Kinds left out, or set in version 1, are a mistake, and never open anything.
    let short = limits(serde_json::json!({"v": 2, "rules": [], "git": "allow"}));
    assert!(short.validate().is_err());
    assert_eq!(short.databases(), Effect::Deny);
    let old = limits(serde_json::json!({"v": 1, "rules": [], "git": "allow"}));
    assert!(old.validate().is_err());
    assert_eq!(old.git(), GitAccess::Deny);
    assert!(
        limits(serde_json::json!({"v": 3, "rules": []}))
            .validate()
            .is_err()
    );
}

#[test]
fn asking_before_changes_is_what_the_console_saves() {
    let l = Limits::ask_before_changes();
    assert_eq!(l.validate(), Ok(()));
    assert_eq!(
        serde_json::to_value(&l).unwrap(),
        serde_json::json!({
            "v": 2,
            "rules": [
                {"effect": "allow", "methods": ["GET", "HEAD", "OPTIONS"]},
                {"effect": "approve"}
            ],
            "git": "approve_push", "databases": "approve", "cloud": "approve", "mcp": "rules"
        })
    );
}

#[test]
fn version_1_with_rules_refuses_every_other_kind() {
    let none = limits(serde_json::json!({"v": 1, "rules": []}));
    assert!(none.validate().is_ok() && none.is_open());
    let some = limits(serde_json::json!({"v": 1, "rules": [{"effect": "allow"}]}));
    assert!(!some.is_open() && !some.asks());
    assert_eq!(some.git(), GitAccess::Deny);
    assert_eq!(some.databases(), Effect::Deny);
    assert_eq!(some.cloud(), Effect::Deny);
    assert_eq!(some.mcp(), McpAccess::Deny);
    assert!(limits(serde_json::json!({"v": 1, "rules": [{"effect": "approve"}]})).asks());
}
