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
        manager: false,
        no_servers: false,
    }
}

fn agent_identity() -> Caller {
    Caller {
        agent: id(AGENT),
        person: None,
        groups: BTreeSet::new(),
        projects: BTreeSet::from([id(PROJECT)]),
        manager: false,
        no_servers: false,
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
        guardrail: effect == Effect::Deny,
        expires_at: None,
        cap: None,
        requested: false,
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
        d(&agent_identity(), &r, &tool("x", Risk::Unreviewed)),
        Decision::Allow {
            rule: Some(id(101))
        }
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
        d(&agent_identity(), &r, &tool("drop", Risk::Destructive)),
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
        Decision::Allow {
            rule: Some(id(102))
        }
    );
    let r = [
        rule(1, Subject::Everyone, Tools::All, Effect::Allow),
        rule(2, Subject::User(id(PERSON)), Tools::All, Effect::Approve),
    ];
    assert_eq!(
        d(&user_agent(), &r, &tool("x", Risk::Write)),
        Decision::Approve {
            rule: Some(id(102))
        }
    );
}

#[test]
fn within_a_level_named_beats_risk_beats_all() {
    let r = [
        rule(1, Subject::Everyone, Tools::All, Effect::Approve),
        rule(2, Subject::Everyone, named(&["read_issue"]), Effect::Allow),
    ];
    assert_eq!(
        d(&agent_identity(), &r, &tool("read_issue", Risk::Read)),
        Decision::Allow {
            rule: Some(id(102))
        }
    );
    let r = [
        rule(1, Subject::Everyone, Tools::All, Effect::Approve),
        rule(2, Subject::Everyone, Tools::UpTo(Risk::Read), Effect::Allow),
    ];
    assert_eq!(
        d(&agent_identity(), &r, &tool("get", Risk::Read)),
        Decision::Allow {
            rule: Some(id(102))
        }
    );
    assert_eq!(
        d(&agent_identity(), &r, &tool("put", Risk::Write)),
        Decision::Approve {
            rule: Some(id(101))
        }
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
        Decision::Approve {
            rule: Some(id(102))
        }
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
        d(&agent_identity(), &r, &tool("new", Risk::Unreviewed)),
        Decision::Hide {
            reason: HideReason::NoRule,
            rule: None
        }
    );
    assert_eq!(
        d(&agent_identity(), &r, &tool("old", Risk::Destructive)),
        Decision::Allow {
            rule: Some(id(101))
        }
    );
}

#[test]
fn expired_rules_do_not_count() {
    let mut r = rule(1, Subject::Everyone, Tools::All, Effect::Allow);
    r.expires_at = Some(now() - Duration::seconds(1));
    assert!(matches!(
        d(&agent_identity(), &[r.clone()], &tool("x", Risk::Read)),
        Decision::Hide { .. }
    ));
    r.expires_at = Some(now() + Duration::seconds(1));
    assert!(matches!(
        d(&agent_identity(), &[r], &tool("x", Risk::Read)),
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
        manager: false,
        no_servers: false,
    };
    for s in [
        Subject::AgentIdentities,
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
        d(&agent_identity(), &r, &tool("x", Risk::Read)),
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
        Decision::Approve {
            rule: Some(id(101))
        }
    );
    // Narrow: allow for the person, approve on the agent. Becomes approve.
    let r = [
        rule(1, Subject::User(id(PERSON)), Tools::All, Effect::Allow),
        rule(2, Subject::Agent(id(AGENT)), Tools::All, Effect::Approve),
    ];
    assert_eq!(
        d(&user_agent(), &r, &tool("x", Risk::Read)),
        Decision::Approve {
            rule: Some(id(102))
        }
    );
}

#[test]
fn a_agent_identities_own_rule_is_the_most_specific() {
    let r = [
        rule(1, Subject::Everyone, Tools::All, Effect::Approve),
        rule(2, Subject::Agent(id(AGENT)), Tools::All, Effect::Allow),
    ];
    assert_eq!(
        d(&agent_identity(), &r, &tool("x", Risk::Read)),
        Decision::Allow {
            rule: Some(id(102))
        }
    );
}

#[test]
fn reachable_needs_an_allow_or_approve_for_this_agent() {
    let deny = [rule(1, Subject::Everyone, Tools::All, Effect::Deny)];
    assert!(!reachable(&agent_identity(), true, &deny, now()));
    let allow = [rule(1, Subject::Everyone, named(&["a"]), Effect::Approve)];
    assert!(reachable(&agent_identity(), true, &allow, now()));
    assert!(!reachable(&agent_identity(), false, &allow, now()));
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
    assert_eq!(
        d(&c, &allow, &changed),
        Decision::Approve {
            rule: Some(id(101))
        }
    );
    assert_eq!(without_approvals(d(&c, &allow, &changed), false), hidden(1));
    assert_eq!(
        without_approvals(d(&c, &allow, &changed), true),
        Decision::Approve {
            rule: Some(id(101))
        }
    );
    // An approve rule likewise.
    let plain = tool("read", Risk::Read);
    assert_eq!(without_approvals(d(&c, &approve, &plain), false), hidden(2));
    // Allow and hide are untouched.
    assert_eq!(
        without_approvals(d(&c, &allow, &plain), false),
        Decision::Allow {
            rule: Some(id(101))
        }
    );
}

#[test]
fn an_owner_or_admin_agent_skips_approval_only_with_approvals_on() {
    let approve = Decision::Approve {
        rule: Some(id(102)),
    };
    let mut manager = user_agent();
    manager.manager = true;
    assert_eq!(
        for_caller(approve, &manager, true),
        Decision::Allow {
            rule: Some(id(102))
        }
    );
    // Without approvals on the plan the tool stays hidden, as for anyone.
    assert!(matches!(
        for_caller(approve, &manager, false),
        Decision::Hide { .. }
    ));
    // A member's agent and an agent identity still wait.
    assert_eq!(for_caller(approve, &user_agent(), true), approve);
    let mut service = agent_identity();
    service.manager = true;
    assert_eq!(for_caller(approve, &service, true), approve);
}

fn dw(c: &Caller, defaults: &Defaults, rules: &[Rule], t: &Tool) -> Decision {
    decide_with(c, true, defaults, rules, t, now())
}

fn open_reads() -> Defaults {
    Defaults {
        user_agents: TierDefaults {
            read: DefaultEffect::Allow,
            write: DefaultEffect::Approve,
            destructive: DefaultEffect::Hide,
        },
        agent_identities: TierDefaults::default(),
    }
}

#[test]
fn defaults_decide_by_caller_kind_and_risk() {
    let defaults = open_reads();
    let (u, s) = (user_agent(), agent_identity());
    let (read, write, wipe) = (
        tool("read", Risk::Read),
        tool("send", Risk::Write),
        tool("wipe", Risk::Destructive),
    );
    assert_eq!(
        dw(&u, &defaults, &[], &read),
        Decision::Allow { rule: None }
    );
    assert_eq!(
        dw(&u, &defaults, &[], &write),
        Decision::Approve { rule: None }
    );
    assert_eq!(
        dw(&u, &defaults, &[], &wipe),
        Decision::Hide {
            reason: HideReason::NoRule,
            rule: None
        }
    );
    // Agent identities have their own defaults: here nothing is open for them.
    assert!(matches!(
        dw(&s, &defaults, &[], &read),
        Decision::Hide { .. }
    ));
}

#[test]
fn defaults_never_open_an_unreviewed_tool() {
    let all_open = Defaults {
        user_agents: TierDefaults {
            read: DefaultEffect::Allow,
            write: DefaultEffect::Allow,
            destructive: DefaultEffect::Allow,
        },
        agent_identities: TierDefaults::default(),
    };
    let new = tool("new", Risk::Unreviewed);
    assert!(matches!(
        dw(&user_agent(), &all_open, &[], &new),
        Decision::Hide { .. }
    ));
}

#[test]
fn a_default_allow_on_a_changed_tool_waits_for_a_person() {
    let mut changed = tool("read", Risk::Read);
    changed.changed = true;
    assert_eq!(
        dw(&user_agent(), &open_reads(), &[], &changed),
        Decision::Approve { rule: None }
    );
}

#[test]
fn changing_the_defaults_never_changes_what_an_exception_says() {
    let read = tool("read", Risk::Read);
    let send = tool("send", Risk::Write);
    let rules = [
        rule(
            1,
            Subject::User(id(PERSON)),
            named(&["send"]),
            Effect::Allow,
        ),
        Rule {
            guardrail: false,
            ..rule(2, Subject::Everyone, named(&["read"]), Effect::Deny)
        },
    ];
    let shut = Defaults::default();
    let open = Defaults {
        user_agents: TierDefaults {
            read: DefaultEffect::Allow,
            write: DefaultEffect::Hide,
            destructive: DefaultEffect::Hide,
        },
        agent_identities: TierDefaults::default(),
    };
    for defaults in [shut, open_reads(), open] {
        assert_eq!(
            dw(&user_agent(), &defaults, &rules, &send),
            Decision::Allow {
                rule: Some(id(101))
            }
        );
        assert_eq!(
            dw(&user_agent(), &defaults, &rules, &read),
            Decision::Hide {
                reason: HideReason::Denied,
                rule: Some(id(102))
            }
        );
    }
}

#[test]
fn a_specific_allow_carves_a_tool_out_of_a_broad_exception_deny() {
    let read = tool("read", Risk::Read);
    let broad = Rule {
        guardrail: false,
        ..rule(1, Subject::Everyone, Tools::All, Effect::Deny)
    };
    let carve = rule(
        2,
        Subject::User(id(PERSON)),
        named(&["read"]),
        Effect::Allow,
    );
    assert_eq!(
        dw(
            &user_agent(),
            &Defaults::default(),
            &[broad.clone(), carve.clone()],
            &read
        ),
        Decision::Allow {
            rule: Some(id(102))
        }
    );
    // The same deny as a guardrail wins over everything.
    let guard = Rule {
        guardrail: true,
        ..broad
    };
    assert_eq!(
        dw(&user_agent(), &Defaults::default(), &[guard, carve], &read),
        Decision::Hide {
            reason: HideReason::Denied,
            rule: Some(id(101))
        }
    );
}

fn asked_for(subject: Subject, up_to: Risk) -> Rule {
    Rule {
        requested: true,
        ..rule(9, subject, Tools::UpTo(up_to), Effect::Allow)
    }
}

#[test]
fn an_access_request_opens_tools_for_one_agent_up_to_what_was_asked() {
    let agent = Subject::Agent(id(AGENT));
    let asked = [asked_for(agent, Risk::Write)];
    for caller in [user_agent(), agent_identity()] {
        let gets = |t: &Tool| dw(&caller, &Defaults::default(), &asked, t);
        let yes = Decision::Allow {
            rule: Some(id(109)),
        };
        assert_eq!(gets(&tool("read", Risk::Read)), yes);
        assert_eq!(gets(&tool("send", Risk::Write)), yes);
        for shut in [
            tool("delete", Risk::Destructive),
            tool("new", Risk::Unreviewed),
        ] {
            assert!(matches!(gets(&shut), Decision::Hide { .. }), "{shut:?}");
        }
        assert!(reachable(&caller, true, &asked, now()));
        let mut limited = caller.clone();
        limited.no_servers = true;
        assert!(!reachable(&limited, true, &asked, now()));
        // Another agent of the same user has nothing.
        let mut other = caller.clone();
        other.agent = id(77);
        assert!(!reachable(&other, true, &asked, now()));
    }
}

#[test]
fn an_access_request_beats_no_deny_and_no_approval() {
    let agent = Subject::Agent(id(AGENT));
    let send = tool("send", Risk::Write);
    let with = |other: Rule| {
        let rules = [asked_for(agent, Risk::Destructive), other];
        dw(&user_agent(), &Defaults::default(), &rules, &send)
    };
    let everyone = |effect| rule(1, Subject::Everyone, Tools::All, effect);
    let plain_deny = |subject| Rule {
        guardrail: false,
        ..rule(1, subject, Tools::All, Effect::Deny)
    };
    let shut = Decision::Hide {
        reason: HideReason::Denied,
        rule: Some(id(101)),
    };
    assert_eq!(with(everyone(Effect::Deny)), shut);
    assert_eq!(with(plain_deny(Subject::Everyone)), shut);
    // What its user holds back from the agent stays held back.
    assert_eq!(with(plain_deny(agent)), shut);
    let waits = Decision::Approve {
        rule: Some(id(101)),
    };
    assert_eq!(with(everyone(Effect::Approve)), waits);
    assert_eq!(with(rule(1, agent, Tools::All, Effect::Approve)), waits);
}

#[test]
fn an_allow_rule_marked_guardrail_is_not_a_guardrail() {
    let read = tool("read", Risk::Read);
    let odd = Rule {
        guardrail: true,
        ..rule(1, Subject::Everyone, Tools::All, Effect::Allow)
    };
    let deny = Rule {
        guardrail: false,
        ..rule(2, Subject::User(id(PERSON)), Tools::All, Effect::Deny)
    };
    assert!(matches!(
        dw(&user_agent(), &Defaults::default(), &[odd, deny], &read),
        Decision::Hide { .. }
    ));
}

#[test]
fn open_defaults_make_the_server_reachable() {
    let u = user_agent();
    assert!(!reachable_with(&u, true, &Defaults::default(), &[], now()));
    assert!(reachable_with(&u, true, &open_reads(), &[], now()));
    assert!(!reachable_with(
        &agent_identity(),
        true,
        &open_reads(),
        &[],
        now()
    ));
    assert!(!reachable_with(&u, false, &open_reads(), &[], now()));
}

fn stored(name: &str, changes: Changes) -> StoredTool {
    StoredTool {
        name: name.to_owned(),
        risk: Risk::Read,
        changes,
    }
}

const SCHEMA: Changes = Changes {
    description: false,
    schema: true,
    hints: false,
};

fn actions(all: OnChange) -> ChangeActions {
    ChangeActions {
        description: all,
        schema: all,
        hints: all,
    }
}

#[test]
fn every_kind_of_change_holds_everyone_until_an_admin_says_otherwise() {
    let policy = ChangePolicy::default();
    assert!(!policy.holds(&user_agent(), Changes::default()));
    for i in 0..3 {
        let changes = Changes {
            description: i == 0,
            schema: i == 1,
            hints: i == 2,
        };
        assert!(policy.holds(&user_agent(), changes));
        assert!(policy.holds(&agent_identity(), changes));
        // Letting one kind run leaves the others held.
        let everyone = ChangeActions {
            schema: OnChange::Run,
            ..Default::default()
        };
        let schema_runs = ChangePolicy {
            everyone,
            exceptions: Vec::new(),
        };
        assert_eq!(schema_runs.holds(&user_agent(), changes), i != 1);
    }
    assert_eq!(OnChange::parse("run"), Some(OnChange::Run));
    assert_eq!(OnChange::parse("allow"), None);
}

#[test]
fn the_most_specific_exception_decides_and_at_one_level_a_hold_wins() {
    let (group, project) = (id(901), id(902));
    let mut caller = user_agent();
    caller.groups.insert(group);
    caller.projects.insert(project);
    let holds = |exceptions: &[(Subject, OnChange)]| {
        ChangePolicy {
            everyone: actions(OnChange::Hold),
            exceptions: exceptions.iter().map(|(s, a)| (*s, actions(*a))).collect(),
        }
        .holds(&caller, SCHEMA)
    };
    use OnChange::{Hold, Run};
    assert!(!holds(&[(Subject::UserAgents, Run)]));
    assert!(holds(&[(Subject::AgentIdentities, Run)]), "not this caller");
    assert!(holds(&[
        (Subject::UserAgents, Run),
        (Subject::Group(group), Hold)
    ]));
    assert!(holds(&[
        (Subject::Group(group), Run),
        (Subject::Project(project), Hold)
    ]));
    assert!(!holds(&[
        (Subject::Group(group), Hold),
        (Subject::User(id(PERSON)), Run)
    ]));
    assert!(holds(&[
        (Subject::User(id(PERSON)), Run),
        (Subject::Agent(caller.agent), Hold)
    ]));
}

#[test]
fn a_held_change_waits_for_an_owners_agent_and_hides_without_approvals() {
    let rules = [rule(1, Subject::Everyone, Tools::All, Effect::Allow)];
    let ask = [rule(2, Subject::Everyone, Tools::All, Effect::Approve)];
    let mut owner = user_agent();
    owner.manager = true;
    let verdict = |rules: &[Rule], changes: &ChangePolicy, approvals: bool, tool: &StoredTool| {
        ServerAccess {
            enabled: true,
            defaults: &Defaults::default(),
            rules,
            changes,
            approvals,
        }
        .verdict(&owner, tool, now())
    };
    let hold = ChangePolicy::default();
    let run = ChangePolicy {
        everyone: actions(OnChange::Run),
        exceptions: Vec::new(),
    };
    let changed = stored("send", SCHEMA);
    let same = stored("send", Changes::default());
    let said = |v: Verdict| (v.decision.as_str(), v.held_for_change);
    assert_eq!(
        said(verdict(&rules, &hold, true, &changed)),
        ("approve", true)
    );
    assert_eq!(
        said(verdict(&rules, &hold, false, &changed)),
        ("hide", true)
    );
    assert_eq!(
        said(verdict(&rules, &run, true, &changed)),
        ("allow", false)
    );
    assert_eq!(said(verdict(&rules, &hold, true, &same)), ("allow", false));
    // An owner's agent skips an ordinary approval, not one a change asks for.
    assert_eq!(said(verdict(&ask, &hold, true, &same)), ("allow", false));
    assert_eq!(
        said(verdict(&ask, &hold, true, &changed)),
        ("approve", true)
    );
    // What the rules hide is not held: nothing to wait for.
    assert_eq!(said(verdict(&[], &hold, true, &changed)), ("hide", false));
    // A skill is hidden, whatever the settings say.
    let skill = stored("skill.report", SCHEMA);
    assert_eq!(said(verdict(&rules, &run, true, &skill)), ("hide", true));
}
