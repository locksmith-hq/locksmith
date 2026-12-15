//! The committed generated files must match the registry, like `openapi.json`'s guard.
//! Regenerate with `cargo run -p ls-flows --bin flow-rules`.

use std::path::Path;

fn committed(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(path).unwrap_or_default()
}

fn assert_fresh(rel: &str, generated: &str) {
    assert!(
        committed(rel) == generated,
        "{rel} is stale: run `cargo run -p ls-flows --bin flow-rules` and commit the result"
    );
}

#[test]
fn grafana_rules_are_up_to_date() {
    let generated = ls_flows::rules::render(ls_flows::all(), ls_flows::rules::Datasources::LOCAL);
    assert_fresh(ls_flows::rules::RULES_PATH, &generated);
}

#[test]
fn console_flow_list_is_up_to_date() {
    assert_fresh(
        ls_flows::typescript::TS_PATH,
        &ls_flows::typescript::render(ls_flows::all()),
    );
}

#[test]
fn every_rule_has_flow_priority_and_runbook_labels() {
    let rules = committed(ls_flows::rules::RULES_PATH);
    for f in ls_flows::all() {
        if f.trigger == ls_flows::Trigger::SentryIssue {
            continue;
        }
        let uid = format!("uid: {}", ls_flows::rules::rule_uid(f));
        let at = rules
            .find(&uid)
            .unwrap_or_else(|| panic!("no rule for {}", f.id));
        let rule = &rules[at..];
        let rule = &rule[..rule[1..].find("      - uid:").map_or(rule.len(), |i| i + 1)];
        assert!(rule.contains(&format!("flow: '{}'", f.id)), "{rule}");
        assert!(
            rule.contains(&format!("priority: {}", f.priority.as_str())),
            "{rule}"
        );
        assert!(
            rule.contains(&format!("runbook: '{}'", f.runbook)),
            "{rule}"
        );
    }
}
