//! Invariants over generated rule sets.

use super::*;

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
