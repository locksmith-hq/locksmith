use std::collections::BTreeSet;

use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::*;

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

const AGENT: u128 = 1;
const PERSON: u128 = 2;
const GROUP: u128 = 3;
const PROJECT: u128 = 4;

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn user_agent() -> Caller {
    Caller {
        agent: id(AGENT),
        person: Some(id(PERSON)),
        groups: BTreeSet::from([id(GROUP)]),
        projects: BTreeSet::from([id(PROJECT)]),
    }
}

fn service_agent() -> Caller {
    Caller {
        agent: id(AGENT),
        person: None,
        groups: BTreeSet::new(),
        projects: BTreeSet::from([id(PROJECT)]),
    }
}

fn tool(name: &str, risk: Risk) -> Tool {
    Tool {
        name: name.into(),
        risk,
        changed: false,
    }
}

fn rule(n: u128, subject: Subject, tools: Tools, effect: Effect) -> Rule {
    Rule {
        id: id(100 + n),
        subject,
        tools,
        effect,
        expires_at: None,
        cap: None,
    }
}

fn named(names: &[&str]) -> Tools {
    Tools::Named(names.iter().map(|s| s.to_string()).collect())
}

fn d(c: &Caller, rules: &[Rule], t: &Tool) -> Decision {
    decide(c, true, rules, t, now())
}

#[test]
fn no_rule_hides() {
    assert_eq!(
        d(&user_agent(), &[], &tool("x", Risk::Read)),
        Decision::Hide {
            reason: HideReason::NoRule,
            rule: None
        }
    );
}

#[test]
fn server_off_hides_everything() {
    let r = [rule(1, Subject::Everyone, Tools::All, Effect::Allow)];
    let got = decide(&user_agent(), false, &r, &tool("x", Risk::Read), now());
    assert_eq!(
        got,
        Decision::Hide {
            reason: HideReason::ServerOff,
            rule: None
        }
    );
}

#[test]
fn everyone_allow_allows() {
    let r = [rule(1, Subject::Everyone, Tools::All, Effect::Allow)];
    assert_eq!(
        d(&service_agent(), &r, &tool("x", Risk::Unreviewed)),
        Decision::Allow { rule: id(101) }
    );
}

#[test]
fn deny_wins_over_a_more_specific_allow() {
    let r = [
        rule(
            1,
            Subject::Agent(id(AGENT)),
            named(&["drop"]),
            Effect::Allow,
        ),
        rule(2, Subject::Everyone, named(&["drop"]), Effect::Deny),
    ];
    assert_eq!(
        d(&service_agent(), &r, &tool("drop", Risk::Destructive)),
        Decision::Hide {
            reason: HideReason::Denied,
            rule: Some(id(102))
        }
    );
}

#[test]
fn the_most_specific_level_decides() {
    let r = [
        rule(1, Subject::Everyone, Tools::All, Effect::Approve),
        rule(2, Subject::Group(id(GROUP)), Tools::All, Effect::Allow),
    ];
    assert_eq!(
        d(&user_agent(), &r, &tool("x", Risk::Write)),
        Decision::Allow { rule: id(102) }
    );
    let r = [
        rule(1, Subject::Everyone, Tools::All, Effect::Allow),
        rule(2, Subject::User(id(PERSON)), Tools::All, Effect::Approve),
    ];
    assert_eq!(
        d(&user_agent(), &r, &tool("x", Risk::Write)),
        Decision::Approve { rule: id(102) }
    );
}

#[test]
fn within_a_level_named_beats_risk_beats_all() {
    let r = [
        rule(1, Subject::Everyone, Tools::All, Effect::Approve),
        rule(2, Subject::Everyone, named(&["read_issue"]), Effect::Allow),
    ];
    assert_eq!(
        d(&service_agent(), &r, &tool("read_issue", Risk::Read)),
        Decision::Allow { rule: id(102) }
    );
    let r = [
        rule(1, Subject::Everyone, Tools::All, Effect::Approve),
        rule(2, Subject::Everyone, Tools::UpTo(Risk::Read), Effect::Allow),
    ];
    assert_eq!(
        d(&service_agent(), &r, &tool("get", Risk::Read)),
        Decision::Allow { rule: id(102) }
    );
    assert_eq!(
        d(&service_agent(), &r, &tool("put", Risk::Write)),
        Decision::Approve { rule: id(101) }
    );
}

#[test]
fn same_selector_approve_beats_allow() {
    let r = [
        rule(1, Subject::Group(id(GROUP)), Tools::All, Effect::Allow),
        rule(
            2,
            Subject::Project(id(PROJECT)),
            Tools::All,
            Effect::Approve,
        ),
    ];
    assert_eq!(
        d(&user_agent(), &r, &tool("x", Risk::Read)),
        Decision::Approve { rule: id(102) }
    );
}

#[test]
fn risk_rules_never_cover_unreviewed_tools() {
    let r = [rule(
        1,
        Subject::Everyone,
        Tools::UpTo(Risk::Destructive),
        Effect::Allow,
    )];
    assert_eq!(
        d(&service_agent(), &r, &tool("new", Risk::Unreviewed)),
        Decision::Hide {
            reason: HideReason::NoRule,
            rule: None
        }
    );
    assert_eq!(
        d(&service_agent(), &r, &tool("old", Risk::Destructive)),
        Decision::Allow { rule: id(101) }
    );
}

#[test]
fn expired_rules_do_not_count() {
    let mut r = rule(1, Subject::Everyone, Tools::All, Effect::Allow);
    r.expires_at = Some(now() - Duration::seconds(1));
    assert!(matches!(
        d(&service_agent(), &[r.clone()], &tool("x", Risk::Read)),
        Decision::Hide { .. }
    ));
    r.expires_at = Some(now() + Duration::seconds(1));
    assert!(matches!(
        d(&service_agent(), &[r], &tool("x", Risk::Read)),
        Decision::Allow { .. }
    ));
}

#[test]
fn subjects_match_only_their_agents() {
    let other = Caller {
        agent: id(9),
        person: Some(id(8)),
        groups: BTreeSet::new(),
        projects: BTreeSet::new(),
    };
    for s in [
        Subject::ServiceAgents,
        Subject::User(id(PERSON)),
        Subject::Group(id(GROUP)),
        Subject::Project(id(PROJECT)),
        Subject::Agent(id(AGENT)),
    ] {
        let r = [rule(1, s, Tools::All, Effect::Allow)];
        assert!(
            matches!(d(&other, &r, &tool("x", Risk::Read)), Decision::Hide { .. }),
            "{s:?}"
        );
    }
    let r = [rule(1, Subject::UserAgents, Tools::All, Effect::Allow)];
    assert!(matches!(
        d(&other, &r, &tool("x", Risk::Read)),
        Decision::Allow { .. }
    ));
    assert!(matches!(
        d(&service_agent(), &r, &tool("x", Risk::Read)),
        Decision::Hide { .. }
    ));
}

#[test]
fn a_user_agents_own_rule_narrows_but_never_widens() {
    // Widen: nothing for the person, an allow on the agent. Still hidden.
    let r = [rule(
        1,
        Subject::Agent(id(AGENT)),
        Tools::All,
        Effect::Allow,
    )];
    assert!(matches!(
        d(&user_agent(), &r, &tool("x", Risk::Read)),
        Decision::Hide { .. }
    ));
    assert!(!reachable(&user_agent(), true, &r, now()));
    // Loosen: approve for the person, allow on the agent. Stays approve.
    let r = [
        rule(1, Subject::User(id(PERSON)), Tools::All, Effect::Approve),
        rule(2, Subject::Agent(id(AGENT)), Tools::All, Effect::Allow),
    ];
    assert_eq!(
        d(&user_agent(), &r, &tool("x", Risk::Read)),
        Decision::Approve { rule: id(101) }
    );
    // Narrow: allow for the person, approve on the agent. Becomes approve.
    let r = [
        rule(1, Subject::User(id(PERSON)), Tools::All, Effect::Allow),
        rule(2, Subject::Agent(id(AGENT)), Tools::All, Effect::Approve),
    ];
    assert_eq!(
        d(&user_agent(), &r, &tool("x", Risk::Read)),
        Decision::Approve { rule: id(102) }
    );
}

#[test]
fn a_service_agents_own_rule_is_the_most_specific() {
    let r = [
        rule(1, Subject::Everyone, Tools::All, Effect::Approve),
        rule(2, Subject::Agent(id(AGENT)), Tools::All, Effect::Allow),
    ];
    assert_eq!(
        d(&service_agent(), &r, &tool("x", Risk::Read)),
        Decision::Allow { rule: id(102) }
    );
}

#[test]
fn reachable_needs_an_allow_or_approve_for_this_agent() {
    let deny = [rule(1, Subject::Everyone, Tools::All, Effect::Deny)];
    assert!(!reachable(&service_agent(), true, &deny, now()));
    let allow = [rule(1, Subject::Everyone, named(&["a"]), Effect::Approve)];
    assert!(reachable(&service_agent(), true, &allow, now()));
    assert!(!reachable(&service_agent(), false, &allow, now()));
}

#[test]
fn names_round_trip() {
    for e in [Effect::Allow, Effect::Approve, Effect::Deny] {
        assert_eq!(Effect::parse(e.as_str()), Some(e));
    }
    for r in [Risk::Unreviewed, Risk::Read, Risk::Write, Risk::Destructive] {
        assert_eq!(Risk::parse(r.as_str()), Some(r));
    }
    assert_eq!(Effect::parse("hold"), None);
}

#[test]
fn without_approvals_a_waiting_tool_is_hidden() {
    let c = user_agent();
    let mut changed = tool("send", Risk::Write);
    changed.changed = true;
    let allow = [rule(1, Subject::Everyone, Tools::All, Effect::Allow)];
    let approve = [rule(2, Subject::Everyone, Tools::All, Effect::Approve)];
    let hidden = |rule: u128| Decision::Hide {
        reason: HideReason::Denied,
        rule: Some(id(100 + rule)),
    };
    // An allow on a changed tool waits for a person; without approvals it is hidden.
    assert_eq!(d(&c, &allow, &changed), Decision::Approve { rule: id(101) });
    assert_eq!(without_approvals(d(&c, &allow, &changed), false), hidden(1));
    assert_eq!(
        without_approvals(d(&c, &allow, &changed), true),
        Decision::Approve { rule: id(101) }
    );
    // An approve rule likewise.
    let plain = tool("read", Risk::Read);
    assert_eq!(without_approvals(d(&c, &approve, &plain), false), hidden(2));
    // Allow and hide are untouched.
    assert_eq!(
        without_approvals(d(&c, &allow, &plain), false),
        Decision::Allow { rule: id(101) }
    );
}
