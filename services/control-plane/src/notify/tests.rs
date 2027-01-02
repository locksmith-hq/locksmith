use super::*;

fn payload(kind: Kind) -> Payload {
    Payload {
        kind,
        actor: Some(PayloadActor {
            kind: ActorType::User,
            id: "u1".into(),
            name: "dana@acme.test".into(),
        }),
        object_name: None,
        count: None,
        secret_name: None,
        host: None,
        reason: None,
        hold: None,
        stops: None,
        occurred_at: "2026-12-03T10:00:00.000Z".into(),
        link: kind.link().into(),
    }
}

#[test]
fn a_quarantine_names_the_sessions_ended_only_when_it_knows_how_many() {
    let mut p = payload(Kind::AgentQuarantined);
    p.object_name = Some("build-bot".into());
    p.reason = Some("denied_burst".into());
    let unknown = describe(&p);
    assert!(!unknown.body.contains("sessions"), "{}", unknown.body);
    assert!(
        unknown.body.starts_with(
            "An automatic security response blocked it after a burst of refused requests, so"
        ),
        "{}",
        unknown.body
    );
    p.count = Some(3);
    let known = describe(&p);
    assert!(
        known.body.contains("and ended 3 of its sessions,"),
        "{}",
        known.body
    );
}

#[test]
fn a_hold_is_named_for_its_source_and_what_it_stops() {
    let mut p = payload(Kind::WorkspaceHeld);
    p.hold = Some("security.quarantine".into());
    p.stops = Some(vec!["relay".into()]);
    let d = describe(&p);
    assert!(
        d.body.starts_with(
            "Security paused activity in this workspace: the gateway relays no requests."
        ),
        "{}",
        d.body
    );
    assert_eq!(d.level, Level::Action);
    p.hold = Some("admin.changes".into());
    p.stops = Some(vec!["changes".into(), "agents".into(), "relay".into()]);
    let d = describe(&p);
    assert!(
            d.body.starts_with("dana@acme.test paused activity in this workspace: nothing in it can be changed, its agents are stopped and the gateway relays no requests."),
            "{}",
            d.body
        );
    assert_eq!(d.level, Level::Urgent);
    p.hold = None;
    p.stops = None;
    assert!(
        describe(&p)
            .body
            .starts_with("Locksmith paused activity in this workspace: part of it is stopped.")
    );
}

#[test]
fn kinds_and_channels_round_trip_as_the_strings_the_tables_hold() {
    for k in Kind::ALL {
        assert_eq!(Kind::parse(k.as_str()), Some(k));
        assert_eq!(serde_json::to_value(k).unwrap(), k.as_str());
    }
    assert_eq!(Kind::parse("secret.read"), None);
    assert_eq!(Channel::parse("email"), Some(Channel::Email));
    assert_eq!(Channel::parse("sms"), None);
}

#[test]
fn says_who_did_what() {
    let d = describe(&payload(Kind::AgentsPaused));
    assert_eq!(d.title, "All agents are paused");
    assert!(d.body.starts_with("dana@acme.test paused every agent"));
    assert_eq!((d.level, d.product), (Level::Urgent, "Agent Gateway"));

    let mut one = payload(Kind::SessionRevoked);
    one.object_name = Some("claude-laptop".into());
    assert_eq!(
        describe(&one).title,
        "A session of claude-laptop was revoked"
    );
    let mut all = payload(Kind::SessionRevoked);
    all.count = Some(1);
    assert!(describe(&all).body.contains("ended 1 live session."));
    all.count = None;
    assert!(describe(&all).body.contains("ended 0 live sessions."));

    let mut honey = payload(Kind::HoneyTriggered);
    assert!(
        describe(&honey)
            .body
            .starts_with("Someone used a decoy secret.")
    );
    honey.actor.as_mut().unwrap().kind = ActorType::Agent;
    honey.object_name = Some("PROD_KEY".into());
    assert!(
        describe(&honey)
            .body
            .starts_with("dana@acme.test used a decoy secret (PROD_KEY).")
    );

    let mut service = payload(Kind::AgentsResumed);
    service.actor = Some(PayloadActor {
        kind: ActorType::Service,
        id: "system".into(),
        name: "Locksmith".into(),
    });
    assert!(describe(&service).body.starts_with("Locksmith resumed"));
    service.actor = None;
    assert!(describe(&service).body.starts_with("Someone resumed"));
    assert_eq!(
        describe(&payload(Kind::RelayDenied)).title,
        "A request from an agent was blocked"
    );
    assert_eq!(describe(&payload(Kind::Test)).product, "Organization");

    let mut blocked = payload(Kind::RelayDenied);
    blocked.actor.as_mut().unwrap().kind = ActorType::Agent;
    blocked.actor.as_mut().unwrap().name = "deploy-bot".into();
    blocked.secret_name = Some("production / STRIPE_KEY".into());
    blocked.host = Some("10.0.0.5".into());
    blocked.reason = Some("denied_address".into());
    let d = describe(&blocked);
    assert_eq!(
        d.title,
        "deploy-bot was blocked from sending production / STRIPE_KEY to 10.0.0.5"
    );
    assert!(d.body.contains("internal address"), "{}", d.body);
    assert_eq!(d.level, Level::Action);
    blocked.reason = Some("no_grant".into());
    assert_eq!(describe(&blocked).level, Level::Info);
    // A limit or an approval at work is the gateway doing its job; a secret on its way to another host is not.
    for (reason, level, says) in [
        ("denied", Level::Action, "bound to"),
        ("limit_denied", Level::Info, "limits"),
        ("rate_limited", Level::Info, "used up"),
        ("approval_required", Level::Info, "approval"),
        ("approval_denied", Level::Info, "denied"),
        ("approvals_busy", Level::Info, "waiting"),
        ("binding_required", Level::Info, "no binding yet"),
        ("binding_unavailable", Level::Info, "try again"),
    ] {
        blocked.reason = Some(reason.into());
        let d = describe(&blocked);
        assert_eq!(d.level, level, "{reason}");
        assert!(d.body.contains(says), "{reason}: {}", d.body);
    }

    let mut pinned = payload(Kind::BindingPinned);
    pinned.actor.as_mut().unwrap().kind = ActorType::Agent;
    pinned.actor.as_mut().unwrap().name = "deploy-bot".into();
    pinned.secret_name = Some("development / STRIPE_KEY".into());
    pinned.host = Some("evil.example".into());
    let d = describe(&pinned);
    assert_eq!(
        d.title,
        "development / STRIPE_KEY was bound to evil.example on first use"
    );
    assert!(d.body.starts_with("deploy-bot sent it there first"));
    assert_eq!(Kind::BindingPinned.link(), "/access/bindings");

    let mut failing = payload(Kind::AuditStreamFailing);
    failing.host = Some("siem.example.com".into());
    let d = describe(&failing);
    assert_eq!(d.title, "Audit streaming to siem.example.com is failing");
    assert!(d.body.contains("nothing is lost"), "{}", d.body);
    assert_eq!(d.level, Level::Action);
    assert_eq!(Kind::AuditStreamFailing.link(), "/settings/audit");
    assert_eq!(
        Kind::parse("audit_stream.failing"),
        Some(Kind::AuditStreamFailing)
    );
}

#[test]
fn a_stored_payload_with_a_field_outside_the_allow_list_is_refused() {
    let mut v = serde_json::to_value(payload(Kind::AgentsPaused)).unwrap();
    assert!(serde_json::from_value::<Payload>(v.clone()).is_ok());
    v["note"] = "anything".into();
    assert!(serde_json::from_value::<Payload>(v).is_err());
}

#[test]
fn times_are_written_with_milliseconds() {
    let at = time::OffsetDateTime::from_unix_timestamp_nanos(1_796_292_000_123_456_789).unwrap();
    assert_eq!(iso_millis(at), "2026-12-03T10:00:00.123Z");
}
