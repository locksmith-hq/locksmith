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

/// CI runs the binary with `--check`: it must pass on the committed file and leave it alone.
#[test]
fn the_generator_agrees_with_the_committed_file() {
    let before = committed(ls_flows::rules::RULES_PATH);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_flow-rules"))
        .arg("--check")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("is up to date"));
    assert!(committed(ls_flows::rules::RULES_PATH) == before);
}
