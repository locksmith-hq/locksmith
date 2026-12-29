//! The evaluator as a spec: every allow and every refusal in a table, then invariants checked over many generated
//! rule sets (a small deterministic generator, so a failure always replays).
//!
//! The callers: an agent identity (agent `A`, no person, scope grant on project `P`) and a user agent (agent `A`,
//! person `X`, group `G`, project `P`). The tools: `r` (reviewed read), `w` (write), `x` (destructive) and `u`
//! (unreviewed). Rule ids are `100 + n`.

use std::collections::BTreeSet;

use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::*;

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

const A: u128 = 1;
const X: u128 = 2;
const G: u128 = 3;
const P: u128 = 4;
/// Another agent, person, group and project of the same org.
const OTHER_A: u128 = 11;
const OTHER_X: u128 = 12;
const OTHER_G: u128 = 13;
const OTHER_P: u128 = 14;

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn service() -> Caller {
    Caller {
        agent: id(A),
        person: None,
        groups: BTreeSet::new(),
        projects: BTreeSet::from([id(P)]),
        manager: false,
        no_servers: false,
    }
}

fn user() -> Caller {
    Caller {
        agent: id(A),
        person: Some(id(X)),
        groups: BTreeSet::from([id(G)]),
        projects: BTreeSet::from([id(P)]),
        manager: false,
        no_servers: false,
    }
}

fn tools() -> [Tool; 4] {
    [
        Tool {
            name: "r".into(),
            risk: Risk::Read,
            changed: false,
        },
        Tool {
            name: "w".into(),
            risk: Risk::Write,
            changed: false,
        },
        Tool {
            name: "x".into(),
            risk: Risk::Destructive,
            changed: false,
        },
        Tool {
            name: "u".into(),
            risk: Risk::Unreviewed,
            changed: false,
        },
    ]
}

fn r(n: u128, subject: Subject, tools: Tools, effect: Effect) -> Rule {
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

fn expiring(mut rule: Rule, seconds: i64) -> Rule {
    rule.expires_at = Some(now() + Duration::seconds(seconds));
    rule
}

fn named(names: &[&str]) -> Tools {
    Tools::Named(names.iter().map(|s| s.to_string()).collect())
}

const ALL: Tools = Tools::All;
const READ: Tools = Tools::UpTo(Risk::Read);
const WRITE: Tools = Tools::UpTo(Risk::Write);
const DESTRUCTIVE: Tools = Tools::UpTo(Risk::Destructive);
const ALLOW: Effect = Effect::Allow;
const APPROVE: Effect = Effect::Approve;
const DENY: Effect = Effect::Deny;

/// The expected answer for one tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum E {
    /// Allowed by rule `100 + n`.
    Al(u128),
    /// Approval needed, by rule `100 + n`.
    Ap(u128),
    /// Denied by rule `100 + n`.
    Dn(u128),
    /// Hidden: no rule covers it.
    No,
    /// Hidden: the server is off.
    Off,
}

impl E {
    fn decision(self) -> Decision {
        match self {
            Self::Al(n) => Decision::Allow {
                rule: Some(id(100 + n)),
            },
            Self::Ap(n) => Decision::Approve {
                rule: Some(id(100 + n)),
            },
            Self::Dn(n) => Decision::Hide {
                reason: HideReason::Denied,
                rule: Some(id(100 + n)),
            },
            Self::No => Decision::Hide {
                reason: HideReason::NoRule,
                rule: None,
            },
            Self::Off => Decision::Hide {
                reason: HideReason::ServerOff,
                rule: None,
            },
        }
    }
}

use E::*;

struct Case {
    name: String,
    caller: Caller,
    enabled: bool,
    rules: Vec<Rule>,
    /// `r`, `w`, `x`, `u`.
    expect: [E; 4],
    reachable: bool,
}

fn case(name: &str, caller: Caller, rules: Vec<Rule>, expect: [E; 4], reachable: bool) -> Case {
    Case {
        name: name.to_owned(),
        caller,
        enabled: true,
        rules,
        expect,
        reachable,
    }
}

#[track_caller]
fn run(cases: Vec<Case>) {
    for c in cases {
        for (tool, want) in tools().iter().zip(c.expect) {
            assert_eq!(
                decide(&c.caller, c.enabled, &c.rules, tool, now()),
                want.decision(),
                "{}: tool {}",
                c.name,
                tool.name
            );
        }
        assert_eq!(
            reachable(&c.caller, c.enabled, &c.rules, now()),
            c.reachable,
            "{}: reachable",
            c.name
        );
    }
}

#[test]
fn defaults_server_off_and_expiry() {
    let mut off = case(
        "off with an allow for everyone",
        user(),
        vec![r(1, Subject::Everyone, ALL, ALLOW)],
        [Off; 4],
        false,
    );
    off.enabled = false;
    let mut off_identity = case(
        "off with the agent's own allow",
        service(),
        vec![r(1, Subject::Agent(id(A)), ALL, ALLOW)],
        [Off; 4],
        false,
    );
    off_identity.enabled = false;
    run(vec![
        case("no rule, agent identity", service(), vec![], [No; 4], false),
        case("no rule, user agent", user(), vec![], [No; 4], false),
        off,
        off_identity,
        case(
            "an expired allow counts for nothing",
            service(),
            vec![expiring(r(1, Subject::Everyone, ALL, ALLOW), -1)],
            [No; 4],
            false,
        ),
        case(
            "an allow that expires exactly now has expired",
            service(),
            vec![expiring(r(1, Subject::Everyone, ALL, ALLOW), 0)],
            [No; 4],
            false,
        ),
        case(
            "an allow that expires later counts",
            service(),
            vec![expiring(r(1, Subject::Everyone, ALL, ALLOW), 1)],
            [Al(1); 4],
            true,
        ),
        case(
            "an expired deny no longer hides",
            service(),
            vec![
                r(1, Subject::Everyone, ALL, ALLOW),
                expiring(r(2, Subject::Everyone, ALL, DENY), -1),
            ],
            [Al(1); 4],
            true,
        ),
        case(
            "an expired approve leaves the allow",
            user(),
            vec![
                r(1, Subject::Everyone, ALL, ALLOW),
                expiring(r(2, Subject::User(id(X)), ALL, APPROVE), -60),
            ],
            [Al(1); 4],
            true,
        ),
        case(
            "an expired agent rule no longer narrows",
            user(),
            vec![
                r(1, Subject::User(id(X)), ALL, ALLOW),
                expiring(r(2, Subject::Agent(id(A)), ALL, APPROVE), -1),
            ],
            [Al(1); 4],
            true,
        ),
        case(
            "an expired agent deny no longer hides",
            user(),
            vec![
                r(1, Subject::User(id(X)), ALL, ALLOW),
                expiring(r(2, Subject::Agent(id(A)), ALL, DENY), -1),
            ],
            [Al(1); 4],
            true,
        ),
        case(
            "only a deny: reached by nothing",
            service(),
            vec![r(1, Subject::Everyone, ALL, DENY)],
            [Dn(1); 4],
            false,
        ),
        case(
            "everything denied but an allow exists: reachable, nothing usable",
            service(),
            vec![
                r(1, Subject::Everyone, ALL, ALLOW),
                r(2, Subject::Everyone, ALL, DENY),
            ],
            [Dn(2); 4],
            true,
        ),
        case(
            "an allow naming a tool the server lacks still reaches it",
            service(),
            vec![r(1, Subject::Everyone, named(&["gone"]), ALLOW)],
            [No; 4],
            true,
        ),
    ]);
}

/// Every subject level a caller belongs to, most specific first, with the rule subject for it.
fn levels(caller: &Caller) -> Vec<(&'static str, Subject)> {
    let mut out = vec![("agent", Subject::Agent(id(A)))];
    if caller.person.is_some() {
        out.push(("user", Subject::User(id(X))));
        out.push(("group", Subject::Group(id(G))));
    }
    out.push(("project", Subject::Project(id(P))));
    out.push(if caller.person.is_some() {
        ("user_agents", Subject::UserAgents)
    } else {
        ("agent_identities", Subject::AgentIdentities)
    });
    out.push(("everyone", Subject::Everyone));
    out
}

#[test]
fn a_deny_at_any_level_beats_an_allow_or_approve_at_any_level() {
    for caller in [service(), user()] {
        for (deny_at, deny_subject) in levels(&caller) {
            for (grant_at, grant_subject) in levels(&caller) {
                for grant in [ALLOW, APPROVE] {
                    for deny_tools in [ALL, named(&["r", "w", "x", "u"])] {
                        let rules = [
                            r(1, grant_subject, named(&["r", "w", "x", "u"]), grant),
                            r(2, deny_subject, deny_tools.clone(), DENY),
                        ];
                        for t in tools() {
                            assert_eq!(
                                decide(&caller, true, &rules, &t, now()),
                                Dn(2).decision(),
                                "deny at {deny_at} ({deny_tools:?}), {grant:?} at {grant_at}, tool {}",
                                t.name
                            );
                        }
                    }
                }
            }
        }
    }
    // A deny by risk hides only what it covers: never an unreviewed tool, never above its risk.
    run(vec![case(
        "a deny up to write next to an allow for all",
        service(),
        vec![
            r(1, Subject::Everyone, ALL, ALLOW),
            r(2, Subject::Agent(id(A)), WRITE, DENY),
        ],
        [Dn(2), Dn(2), Al(1), Al(1)],
        true,
    )]);
}

#[test]
fn the_most_specific_level_decides_whatever_its_effect() {
    for caller in [service(), user()] {
        let all = levels(&caller);
        for (i, (near_at, near)) in all.iter().enumerate() {
            // A user agent's own rule only narrows: see the table below.
            if caller.person.is_some() && *near_at == "agent" {
                continue;
            }
            for (far_at, far) in &all[i + 1..] {
                // Group and project are one level: see `group_and_project_are_one_level`.
                if (*near_at, *far_at) == ("group", "project") {
                    continue;
                }
                for (near_effect, far_effect, want) in
                    [(ALLOW, APPROVE, Al(1)), (APPROVE, ALLOW, Ap(1))]
                {
                    // The far rule even names the tools: the level comes before the selector.
                    let rules = [
                        r(1, *near, ALL, near_effect),
                        r(2, *far, named(&["r", "w", "x", "u"]), far_effect),
                    ];
                    for t in tools() {
                        assert_eq!(
                            decide(&caller, true, &rules, &t, now()),
                            want.decision(),
                            "{near_effect:?} at {near_at} over {far_effect:?} at {far_at}, tool {}",
                            t.name
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn group_and_project_are_one_level() {
    run(vec![
        case(
            "approve beats allow across the two",
            user(),
            vec![
                r(1, Subject::Group(id(G)), ALL, ALLOW),
                r(2, Subject::Project(id(P)), ALL, APPROVE),
            ],
            [Ap(2); 4],
            true,
        ),
        case(
            "and the other way round",
            user(),
            vec![
                r(1, Subject::Group(id(G)), ALL, APPROVE),
                r(2, Subject::Project(id(P)), ALL, ALLOW),
            ],
            [Ap(1); 4],
            true,
        ),
        case(
            "a named group rule beats an all-tools project rule",
            user(),
            vec![
                r(1, Subject::Group(id(G)), named(&["w"]), ALLOW),
                r(2, Subject::Project(id(P)), ALL, APPROVE),
            ],
            [Ap(2), Al(1), Ap(2), Ap(2)],
            true,
        ),
        case(
            "a risk project rule beats an all-tools group rule",
            user(),
            vec![
                r(1, Subject::Group(id(G)), ALL, ALLOW),
                r(2, Subject::Project(id(P)), READ, APPROVE),
            ],
            [Ap(2), Al(1), Al(1), Al(1)],
            true,
        ),
    ]);
}

#[test]
fn within_a_level_named_beats_risk_beats_all_and_approve_beats_allow_on_a_tie() {
    for (who, caller, subject) in [
        ("agent identity's own", service(), Subject::Agent(id(A))),
        ("person", user(), Subject::User(id(X))),
        ("project", service(), Subject::Project(id(P))),
        ("everyone", user(), Subject::Everyone),
    ] {
        let cases = vec![
            case(
                "named allow over risk approve over all allow",
                caller.clone(),
                vec![
                    r(1, subject, ALL, ALLOW),
                    r(2, subject, WRITE, APPROVE),
                    r(3, subject, named(&["w"]), ALLOW),
                ],
                [Ap(2), Al(3), Al(1), Al(1)],
                true,
            ),
            case(
                "named approve over risk allow over all approve",
                caller.clone(),
                vec![
                    r(1, subject, ALL, APPROVE),
                    r(2, subject, WRITE, ALLOW),
                    r(3, subject, named(&["r", "u"]), APPROVE),
                ],
                [Ap(3), Al(2), Ap(1), Ap(3)],
                true,
            ),
            case(
                "two all-tools rules: approve wins",
                caller.clone(),
                vec![r(1, subject, ALL, ALLOW), r(2, subject, ALL, APPROVE)],
                [Ap(2); 4],
                true,
            ),
            case(
                "two named rules: approve wins on the tools both name",
                caller.clone(),
                vec![
                    r(1, subject, named(&["r", "w"]), APPROVE),
                    r(2, subject, named(&["w", "x"]), ALLOW),
                ],
                [Ap(1), Ap(1), Al(2), No],
                true,
            ),
            case(
                "two risk rules tie whatever their ceilings: approve wins where both cover",
                caller.clone(),
                vec![
                    r(1, subject, DESTRUCTIVE, ALLOW),
                    r(2, subject, READ, APPROVE),
                ],
                [Ap(2), Al(1), Al(1), No],
                true,
            ),
        ];
        run(cases
            .into_iter()
            .map(|mut c| {
                c.name = format!("{who}: {}", c.name);
                c
            })
            .collect());
    }
}

#[test]
fn risk_ceilings_cover_reviewed_tools_up_to_them_and_never_an_unreviewed_one() {
    for caller in [service(), user()] {
        run(vec![
            case(
                "read",
                caller.clone(),
                vec![r(1, Subject::Everyone, READ, ALLOW)],
                [Al(1), No, No, No],
                true,
            ),
            case(
                "write",
                caller.clone(),
                vec![r(1, Subject::Everyone, WRITE, ALLOW)],
                [Al(1), Al(1), No, No],
                true,
            ),
            case(
                "destructive",
                caller.clone(),
                vec![r(1, Subject::Everyone, DESTRUCTIVE, APPROVE)],
                [Ap(1), Ap(1), Ap(1), No],
                true,
            ),
            case(
                "all covers the unreviewed tool",
                caller.clone(),
                vec![r(1, Subject::Everyone, ALL, ALLOW)],
                [Al(1); 4],
                true,
            ),
            case(
                "a name covers the unreviewed tool",
                caller.clone(),
                vec![r(1, Subject::Everyone, named(&["u"]), ALLOW)],
                [No, No, No, Al(1)],
                true,
            ),
            case(
                "a deny by risk never hides an unreviewed tool",
                caller.clone(),
                vec![
                    r(1, Subject::Everyone, ALL, ALLOW),
                    r(2, Subject::Everyone, DESTRUCTIVE, DENY),
                ],
                [Dn(2), Dn(2), Dn(2), Al(1)],
                true,
            ),
            case(
                "a named rule does not care about review",
                caller.clone(),
                vec![r(1, Subject::Everyone, named(&["x", "u"]), APPROVE)],
                [No, No, Ap(1), Ap(1)],
                true,
            ),
        ]);
    }
    // The ceilings, one by one, against every risk.
    for (max, covered) in [
        (Risk::Read, [true, false, false, false]),
        (Risk::Write, [true, true, false, false]),
        (Risk::Destructive, [true, true, true, false]),
        // Not a ceiling the API takes, but the evaluator still never covers an unreviewed tool with it.
        (Risk::Unreviewed, [false, false, false, false]),
    ] {
        for (t, want) in tools().iter().zip(covered) {
            assert_eq!(Tools::UpTo(max).covers(t), want, "{max:?} on {}", t.name);
        }
    }
}

#[test]
fn subjects_reach_only_their_own_agents() {
    let other_person = Caller {
        agent: id(OTHER_A),
        person: Some(id(OTHER_X)),
        groups: BTreeSet::from([id(OTHER_G)]),
        projects: BTreeSet::from([id(OTHER_P)]),
        manager: false,
        no_servers: false,
    };
    let other_identity = Caller {
        agent: id(OTHER_A),
        person: None,
        groups: BTreeSet::new(),
        projects: BTreeSet::new(),
        manager: false,
        no_servers: false,
    };
    // (subject, agent identity, user agent, other person's agent, other agent identity)
    for (subject, matches) in [
        (Subject::Everyone, [true, true, true, true]),
        (Subject::AgentIdentities, [true, false, false, true]),
        (Subject::UserAgents, [false, true, true, false]),
        (Subject::User(id(X)), [false, true, false, false]),
        (Subject::Group(id(G)), [false, true, false, false]),
        (Subject::Project(id(P)), [true, true, false, false]),
        (Subject::Agent(id(A)), [true, true, false, false]),
        (Subject::User(id(OTHER_X)), [false, false, true, false]),
        (Subject::Group(id(OTHER_G)), [false, false, true, false]),
        (Subject::Project(id(OTHER_P)), [false, false, true, false]),
        (Subject::Agent(id(OTHER_A)), [false, false, true, true]),
    ] {
        for (caller, want) in [
            service(),
            user(),
            other_person.clone(),
            other_identity.clone(),
        ]
        .iter()
        .zip(matches)
        {
            assert_eq!(subject.matches(caller), want, "{subject:?} on {caller:?}");
            // As an allow: an agent identity's own agent rule decides; a user agent's own agent rule never grants.
            let grants = want && !(caller.person.is_some() && matches!(subject, Subject::Agent(_)));
            let rules = [r(1, subject, ALL, ALLOW)];
            let got = decide(caller, true, &rules, &tools()[0], now());
            let expected = if grants { Al(1) } else { No };
            assert_eq!(got, expected.decision(), "{subject:?} on {caller:?}");
            assert_eq!(
                reachable(caller, true, &rules, now()),
                grants,
                "{subject:?} reach"
            );
            // As a deny: it hides whatever it matches, a user agent's own included.
            let rules = [
                r(1, Subject::Everyone, ALL, ALLOW),
                r(2, subject, ALL, DENY),
            ];
            let got = decide(caller, true, &rules, &tools()[0], now());
            assert_eq!(
                got,
                if want { Dn(2) } else { Al(1) }.decision(),
                "{subject:?} deny"
            );
        }
    }
}

/// On a user agent the agent's own rule is weighed against the person's answer: the stricter of the two wins, and
/// on a tie the person's rule is the one named. It never grants by itself.
#[test]
fn a_user_agents_own_rule_only_narrows() {
    // (the person's answer by rule 1, the agent's own by rule 2, expected)
    let person = |e: Option<Effect>| e.map(|e| r(1, Subject::User(id(X)), ALL, e));
    let own = |e: Option<Effect>| e.map(|e| r(2, Subject::Agent(id(A)), ALL, e));
    for (base, mine, want, reach) in [
        (None, None, No, false),
        (None, Some(ALLOW), No, false),
        (None, Some(APPROVE), No, false),
        (None, Some(DENY), Dn(2), false),
        (Some(ALLOW), None, Al(1), true),
        (Some(ALLOW), Some(ALLOW), Al(1), true),
        (Some(ALLOW), Some(APPROVE), Ap(2), true),
        (Some(ALLOW), Some(DENY), Dn(2), true),
        (Some(APPROVE), None, Ap(1), true),
        (Some(APPROVE), Some(ALLOW), Ap(1), true),
        (Some(APPROVE), Some(APPROVE), Ap(1), true),
        (Some(APPROVE), Some(DENY), Dn(2), true),
        (Some(DENY), Some(ALLOW), Dn(1), false),
        (Some(DENY), Some(APPROVE), Dn(1), false),
    ] {
        let rules: Vec<Rule> = [person(base), own(mine)].into_iter().flatten().collect();
        let got = decide(&user(), true, &rules, &tools()[0], now());
        assert_eq!(got, want.decision(), "person {base:?}, agent {mine:?}");
        assert_eq!(
            reachable(&user(), true, &rules, now()),
            reach,
            "person {base:?}, agent {mine:?}"
        );
    }
    run(vec![
        case(
            "the agent's rule narrows only the tools it covers",
            user(),
            vec![
                r(1, Subject::User(id(X)), ALL, ALLOW),
                r(2, Subject::Agent(id(A)), named(&["w", "x"]), APPROVE),
            ],
            [Al(1), Ap(2), Ap(2), Al(1)],
            true,
        ),
        case(
            "the person's answer comes from the most specific of the other levels",
            user(),
            vec![
                r(1, Subject::Everyone, ALL, APPROVE),
                r(2, Subject::Group(id(G)), ALL, ALLOW),
                r(3, Subject::Agent(id(A)), named(&["r"]), APPROVE),
            ],
            [Ap(3), Al(2), Al(2), Al(2)],
            true,
        ),
        case(
            "an agent rule by risk narrows reviewed tools only",
            user(),
            vec![
                r(1, Subject::UserAgents, ALL, ALLOW),
                r(2, Subject::Agent(id(A)), DESTRUCTIVE, APPROVE),
            ],
            [Ap(2), Ap(2), Ap(2), Al(1)],
            true,
        ),
        case(
            "among the agent's own rules the best one is weighed",
            user(),
            vec![
                r(1, Subject::User(id(X)), ALL, ALLOW),
                r(2, Subject::Agent(id(A)), ALL, APPROVE),
                r(3, Subject::Agent(id(A)), named(&["r"]), ALLOW),
            ],
            [Al(1), Ap(2), Ap(2), Ap(2)],
            true,
        ),
        // An agent identity's own rule is simply the most specific level: it widens too.
        case(
            "an agent identity's own allow over an approve for everyone",
            service(),
            vec![
                r(1, Subject::Everyone, ALL, APPROVE),
                r(2, Subject::Agent(id(A)), ALL, ALLOW),
            ],
            [Al(2); 4],
            true,
        ),
        case(
            "an agent identity's own allow with nothing else",
            service(),
            vec![r(1, Subject::Agent(id(A)), named(&["x"]), ALLOW)],
            [No, No, Al(1), No],
            true,
        ),
    ]);
}

#[test]
fn user_agents_and_agent_identities_split_the_org() {
    let rules = vec![
        r(1, Subject::UserAgents, ALL, ALLOW),
        r(2, Subject::AgentIdentities, READ, APPROVE),
    ];
    run(vec![
        case("a user agent", user(), rules.clone(), [Al(1); 4], true),
        case(
            "an agent identity",
            service(),
            rules,
            [Ap(2), No, No, No],
            true,
        ),
        case(
            "agent identities only: a user agent reaches nothing",
            user(),
            vec![r(1, Subject::AgentIdentities, ALL, ALLOW)],
            [No; 4],
            false,
        ),
        case(
            "user agents only: an agent identity reaches nothing",
            service(),
            vec![r(1, Subject::UserAgents, ALL, ALLOW)],
            [No; 4],
            false,
        ),
        case(
            "user agents beat everyone",
            user(),
            vec![
                r(1, Subject::Everyone, ALL, APPROVE),
                r(2, Subject::UserAgents, ALL, ALLOW),
            ],
            [Al(2); 4],
            true,
        ),
        case(
            "a project beats agent identities",
            service(),
            vec![
                r(1, Subject::AgentIdentities, ALL, ALLOW),
                r(2, Subject::Project(id(P)), ALL, APPROVE),
            ],
            [Ap(2); 4],
            true,
        ),
    ]);
}

// ---------------------------------------------------------------------------------------------------------------
// Invariants over generated rule sets

/// A small linear congruential generator: deterministic, no crate.
struct Gen(u64);

impl Gen {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn pick<T: Clone>(&mut self, from: &[T]) -> T {
        from[(self.next() as usize) % from.len()].clone()
    }

    fn subject(&mut self) -> Subject {
        self.pick(&[
            Subject::Everyone,
            Subject::UserAgents,
            Subject::AgentIdentities,
            Subject::User(id(X)),
            Subject::Group(id(G)),
            Subject::Project(id(P)),
            Subject::Agent(id(A)),
            Subject::User(id(OTHER_X)),
            Subject::Group(id(OTHER_G)),
            Subject::Project(id(OTHER_P)),
            Subject::Agent(id(OTHER_A)),
        ])
    }

    fn tools(&mut self) -> Tools {
        self.pick(&[
            ALL,
            READ,
            WRITE,
            DESTRUCTIVE,
            named(&["r"]),
            named(&["w", "u"]),
            named(&["x", "r"]),
            named(&["gone"]),
        ])
    }

    fn rule(&mut self, n: u128, subject: Subject, effect: Effect) -> Rule {
        let mut rule = r(n, subject, self.tools(), effect);
        rule.expires_at = self
            .pick(&[None, None, None, Some(-10), Some(3600)])
            .map(|s| now() + Duration::seconds(s));
        if matches!(subject, Subject::Project(_)) {
            rule.cap = self.pick(&[
                None,
                Some(Risk::Unreviewed),
                Some(Risk::Read),
                Some(Risk::Write),
                Some(Risk::Destructive),
            ]);
        }
        rule
    }

    fn rules(&mut self) -> Vec<Rule> {
        let len = (self.next() % 7) as u128;
        (0..len)
            .map(|n| {
                let subject = self.subject();
                let effect = self.pick(&[ALLOW, ALLOW, APPROVE, DENY]);
                self.rule(n, subject, effect)
            })
            .collect()
    }
}

fn other_subjects() -> [Subject; 4] {
    [
        Subject::User(id(OTHER_X)),
        Subject::Group(id(OTHER_G)),
        Subject::Project(id(OTHER_P)),
        Subject::Agent(id(OTHER_A)),
    ]
}

fn kind(d: Decision) -> (&'static str, Option<HideReason>) {
    match d {
        Decision::Hide { reason, .. } => ("hide", Some(reason)),
        other => (other.as_str(), None),
    }
}

#[test]
fn invariants_hold_over_generated_rule_sets() {
    let mut g = Gen(0x5eed_1234_abcd_0042);
    for round in 0..4000 {
        let rules = g.rules();
        for caller in [service(), user()] {
            let reach = reachable(&caller, true, &rules, now());
            // A server that is off hides everything, whatever the rules.
            assert!(!reachable(&caller, false, &rules, now()), "{round}");
            let changed = [
                Tool {
                    name: "r".into(),
                    risk: Risk::Unreviewed,
                    changed: true,
                },
                Tool {
                    name: "u".into(),
                    risk: Risk::Unreviewed,
                    changed: true,
                },
            ];
            for t in tools().into_iter().chain(changed) {
                assert_eq!(
                    decide(&caller, false, &rules, &t, now()),
                    Off.decision(),
                    "{round}"
                );
                let before = decide(&caller, true, &rules, &t, now());
                let ctx = || {
                    format!(
                        "round {round}, {caller:?}, tool {}, rules {rules:#?}",
                        t.name
                    )
                };

                // The deciding rule is one of the set, live, for this caller, covering the tool, with that effect.
                if let Some(rule_id) = before.rule() {
                    let rule = rules.iter().find(|r| r.id == rule_id).unwrap();
                    assert!(
                        rule.live(now()) && rule.subject.matches(&caller),
                        "{}",
                        ctx()
                    );
                    assert!(rule.covers(&t), "{}", ctx());
                    let effect = match before {
                        Decision::Allow { .. } => ALLOW,
                        Decision::Approve { .. } => APPROVE,
                        Decision::Hide { .. } => DENY,
                    };
                    assert_eq!(rule.effect_on(&t), effect, "{}", ctx());
                    // A rule held to a project ceiling only lets through reviewed tools at or below it.
                    if let (Some(cap), false) = (rule.cap, effect == DENY) {
                        assert!(t.risk != Risk::Unreviewed && t.risk <= cap, "{}", ctx());
                    }
                }
                // A tool that changed since its review never runs without a person.
                if t.changed {
                    assert!(!matches!(before, Decision::Allow { .. }), "{}", ctx());
                }
                // Not reachable: nothing is usable.
                if !reach {
                    assert!(matches!(before, Decision::Hide { .. }), "{}", ctx());
                }

                // Adding a deny never loosens: the answer stays, or the tool is hidden by that deny.
                let subject = g.subject();
                let deny = g.rule(50, subject, DENY);
                let mut with = rules.clone();
                with.push(deny.clone());
                let after = decide(&caller, true, &with, &t, now());
                assert!(
                    after.strictness() >= before.strictness(),
                    "{}: {deny:?} gave {after:?} from {before:?}",
                    ctx()
                );
                if !matches!(before, Decision::Hide { .. }) {
                    assert!(
                        after == before || after.rule().is_some_and(|id| id.as_u128() >= 150),
                        "{}: {deny:?}",
                        ctx()
                    );
                }

                // A rule for another agent, person, group or project changes nothing for this caller.
                for subject in other_subjects() {
                    for effect in [ALLOW, APPROVE, DENY] {
                        let mut with = rules.clone();
                        with.push(r(60, subject, ALL, effect));
                        assert_eq!(decide(&caller, true, &with, &t, now()), before, "{}", ctx());
                        assert_eq!(reachable(&caller, true, &with, now()), reach, "{}", ctx());
                    }
                }

                // Expired rules are as good as gone.
                let live: Vec<Rule> = rules.iter().filter(|r| r.live(now())).cloned().collect();
                assert_eq!(decide(&caller, true, &live, &t, now()), before, "{}", ctx());

                // An access request's rule opens what nothing decided and touches nothing else. The agent's own
                // narrowing still holds, and only the agent or user it is for has it.
                for subject in [
                    Subject::Agent(id(A)),
                    Subject::User(id(X)),
                    Subject::Agent(id(OTHER_A)),
                ] {
                    for up_to in [Risk::Read, Risk::Write, Risk::Destructive] {
                        let asked = Rule {
                            requested: true,
                            ..r(70, subject, Tools::UpTo(up_to), ALLOW)
                        };
                        let mut with = rules.clone();
                        with.push(asked);
                        let after = decide(&caller, true, &with, &t, now());
                        let undecided = matches!(
                            before,
                            Decision::Hide {
                                reason: HideReason::NoRule,
                                ..
                            }
                        );
                        let own_deny = caller.person.is_some()
                            && rules.iter().any(|r| {
                                r.live(now())
                                    && r.effect == DENY
                                    && r.subject == Subject::Agent(id(A))
                                    && r.covers(&t)
                            });
                        let theirs = subject.matches(&caller);
                        let covered = t.risk != Risk::Unreviewed && t.risk <= up_to;
                        if undecided && theirs && covered && !own_deny {
                            assert!(!matches!(after, Decision::Hide { .. }), "{}", ctx());
                            assert!(
                                !t.changed || !matches!(after, Decision::Allow { .. }),
                                "{}",
                                ctx()
                            );
                            assert!(reachable(&caller, true, &with, now()), "{}", ctx());
                        } else {
                            assert_eq!(
                                matches!(after, Decision::Hide { .. }),
                                matches!(before, Decision::Hide { .. }),
                                "{}",
                                ctx()
                            );
                            if !undecided {
                                assert_eq!(after, before, "{}", ctx());
                            }
                        }
                        assert_eq!(
                            reachable(&caller, true, &with, now()),
                            reach || theirs,
                            "{}",
                            ctx()
                        );
                    }
                }

                // The order of the rules never changes what kind of answer it is.
                let mut reversed = rules.clone();
                reversed.reverse();
                assert_eq!(
                    kind(decide(&caller, true, &reversed, &t, now())),
                    kind(before),
                    "{}",
                    ctx()
                );

                // A user agent's own rules only narrow: without them the answer is never stricter.
                if caller.person.is_some() {
                    let without: Vec<Rule> = rules
                        .iter()
                        .filter(|r| {
                            !matches!(r.subject, Subject::Agent(a) if a == id(A))
                                || r.effect == DENY
                        })
                        .cloned()
                        .collect();
                    let base = decide(&caller, true, &without, &t, now());
                    assert!(before.strictness() >= base.strictness(), "{}", ctx());
                    assert_eq!(
                        reachable(&caller, true, &without, now()),
                        reach,
                        "{}",
                        ctx()
                    );
                }
            }
        }
    }
}

fn changed_tool(name: &str) -> Tool {
    Tool {
        name: name.into(),
        risk: Risk::Unreviewed,
        changed: true,
    }
}

#[test]
fn named_allow_on_a_changed_tool_waits_for_a_person() {
    // An admin allowed `send_email` by name; the upstream then changed its description, so nobody has reviewed what
    // it does now.
    let rules = [r(1, Subject::Everyone, named(&["send_email"]), ALLOW)];
    for caller in [service(), user()] {
        assert_eq!(
            decide(&caller, true, &rules, &changed_tool("send_email"), now()),
            Decision::Approve {
                rule: Some(id(101))
            }
        );
        // Reviewed again, the rule allows it as before.
        let reviewed = Tool {
            name: "send_email".into(),
            risk: Risk::Write,
            changed: false,
        };
        assert_eq!(
            decide(&caller, true, &rules, &reviewed, now()),
            Decision::Allow {
                rule: Some(id(101))
            }
        );
    }
}

#[test]
fn all_tools_allow_on_a_changed_tool_waits_for_a_person_and_a_deny_still_hides_it() {
    // What migration 0074 writes for an old binding's default: everyone, all tools, allow.
    let allow = r(1, Subject::Everyone, ALL, ALLOW);
    assert_eq!(
        decide(
            &user(),
            true,
            std::slice::from_ref(&allow),
            &changed_tool("t"),
            now()
        ),
        Decision::Approve {
            rule: Some(id(101))
        }
    );
    // A tool first seen and never reviewed is not a changed one: the old default keeps working for it.
    let fresh = Tool {
        name: "t".into(),
        risk: Risk::Unreviewed,
        changed: false,
    };
    assert_eq!(
        decide(&user(), true, std::slice::from_ref(&allow), &fresh, now()),
        Decision::Allow {
            rule: Some(id(101))
        }
    );
    // An approve stays approve and a deny stays a deny.
    let approve = r(2, Subject::User(id(X)), named(&["t"]), APPROVE);
    assert_eq!(
        decide(
            &user(),
            true,
            &[allow.clone(), approve],
            &changed_tool("t"),
            now()
        ),
        Decision::Approve {
            rule: Some(id(102))
        }
    );
    let deny = r(3, Subject::Everyone, named(&["t"]), DENY);
    assert_eq!(
        decide(&user(), true, &[allow, deny], &changed_tool("t"), now()),
        Decision::Hide {
            reason: HideReason::Denied,
            rule: Some(id(103))
        }
    );
}

#[test]
fn a_project_admins_rule_is_held_to_the_ceiling_the_server_has_now() {
    let project_rule = |tools: Tools, cap: Option<Risk>| {
        let mut rule = r(1, Subject::Project(id(P)), tools, ALLOW);
        rule.cap = cap;
        rule
    };
    let delete_repo = |risk: Risk| Tool {
        name: "delete_repo".into(),
        risk,
        changed: false,
    };
    let no_rule = Decision::Hide {
        reason: HideReason::NoRule,
        rule: None,
    };
    for caller in [service(), user()] {
        // Written when `delete_repo` was reviewed `read` under a `read` ceiling.
        let rule = project_rule(named(&["delete_repo"]), Some(Risk::Read));
        assert_eq!(
            decide(
                &caller,
                true,
                std::slice::from_ref(&rule),
                &delete_repo(Risk::Read),
                now()
            ),
            Decision::Allow {
                rule: Some(id(101))
            }
        );
        // Re-reviewed above the ceiling after the rule exists: the rule no longer covers it.
        assert_eq!(
            decide(
                &caller,
                true,
                std::slice::from_ref(&rule),
                &delete_repo(Risk::Destructive),
                now()
            ),
            no_rule
        );
        // Its description changed, so it is unreviewed: not covered either.
        assert_eq!(
            decide(
                &caller,
                true,
                std::slice::from_ref(&rule),
                &changed_tool("delete_repo"),
                now()
            ),
            no_rule
        );
        // The ceiling was lowered to none: only the project admin's denies are left, and the server is not reachable
        // through the rule.
        let lowered = project_rule(named(&["delete_repo"]), Some(Risk::Unreviewed));
        assert_eq!(
            decide(
                &caller,
                true,
                std::slice::from_ref(&lowered),
                &delete_repo(Risk::Read),
                now()
            ),
            no_rule
        );
        assert!(!reachable(&caller, true, &[lowered], now()));
        // An all-tools rule held to `write` covers reviewed tools up to `write` only.
        let all = project_rule(ALL, Some(Risk::Write));
        assert_eq!(
            decide(
                &caller,
                true,
                std::slice::from_ref(&all),
                &delete_repo(Risk::Write),
                now()
            ),
            Decision::Allow {
                rule: Some(id(101))
            }
        );
        assert_eq!(
            decide(
                &caller,
                true,
                &[all],
                &delete_repo(Risk::Destructive),
                now()
            ),
            no_rule
        );
        // A rule an owner or admin wrote for the project is not held to the ceiling.
        let admins = project_rule(named(&["delete_repo"]), None);
        assert_eq!(
            decide(
                &caller,
                true,
                &[admins],
                &delete_repo(Risk::Destructive),
                now()
            ),
            Decision::Allow {
                rule: Some(id(101))
            }
        );
        // A project admin's deny holds whatever the ceiling.
        let mut deny = project_rule(named(&["delete_repo"]), Some(Risk::Unreviewed));
        deny.effect = DENY;
        let everyone = r(2, Subject::Everyone, ALL, ALLOW);
        assert_eq!(
            decide(
                &caller,
                true,
                &[deny, everyone],
                &delete_repo(Risk::Read),
                now()
            ),
            Decision::Hide {
                reason: HideReason::Denied,
                rule: Some(id(101))
            }
        );
    }
}
