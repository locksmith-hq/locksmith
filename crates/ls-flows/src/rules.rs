//! Grafana alert rules for the critical flows, in Grafana's file-provisioning format
//! (`apiVersion: 1`, `groups`). One rule per flow, or two for a share, labelled `flow`, `priority` and `runbook`:
//!
//! - [`Trigger::EveryFailure`]: a Loki rule that fires on any failure event of the flow in the
//!   last five minutes. It matches the critical level (`detected_level` critical or fatal) or the
//!   event's `critical="true"` field, so it works whether or not the telemetry stage maps the
//!   field to the critical level yet.
//! - [`Trigger::Ratio`]: a PromQL rule on the share of `failure` and `abandoned` runs in the
//!   window, and next to it a Loki rule (uid ending in `-count`) on a fixed number of failure
//!   events, which fires while there are too few runs for a share to mean anything. They are two
//!   rules because one expression over both would be empty whenever either side has no data. The
//!   count leaves out a target that failed (`error.type` starting with `upstream_`): one agent that
//!   keeps calling a host that is down is not Locksmith failing, and the share still sees it.
//! - [`Trigger::Absent`]: a PromQL rule that fires when the flow had no `ok` run in the window
//!   while the service reported any flow run at all (so an idle or stopped install stays quiet).
//! - [`Trigger::SentryIssue`]: no Grafana rule; Sentry alerts on the console's issue.
//!
//! Every query keeps the [`ENV_LABEL`] of the service that reported it, so each environment (dev, prod, an
//! on-premise install) alerts on its own and the alert says which one failed. A service that sends no
//! environment gives one series with the label empty, as before.
//!
//! The output is deterministic: flows in id order, fixed key order, no timestamps.

use std::fmt::Write as _;

use crate::{COUNTER, CriticalFlow, Failures, Trigger};

/// The repository path the generator writes the rules to.
pub const RULES_PATH: &str = "infra/observability/rules/critical-flows.yaml";

/// Where a rule's queries run.
#[derive(Clone, Copy, Debug)]
pub struct Datasources {
    pub loki: &'static str,
    pub prometheus: &'static str,
}

impl Datasources {
    /// The data source uids of `grafana/otel-lgtm`, the local and on-premise bundled Grafana.
    pub const LOCAL: Self = Self {
        loki: "loki",
        prometheus: "prometheus",
    };
}

/// The OpenTelemetry resource attribute `deployment.environment.name` as Loki and Prometheus name it. Every
/// query sums by it, so it becomes a label of the alert.
pub const ENV_LABEL: &str = "deployment_environment_name";

/// The rule group's folder in Grafana.
pub const FOLDER: &str = "Critical flows";

/// The Grafana rule uid of a flow (letters, digits and `-` only, at most 40 characters).
pub fn rule_uid(flow: &CriticalFlow) -> String {
    let uid: String = format!("lsflow-{}", flow.id)
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    uid.chars().take(40).collect()
}

/// The uid of a [`Trigger::Ratio`] flow's second rule, the fixed number of failures.
pub fn count_rule_uid(flow: &CriticalFlow) -> String {
    const SUFFIX: &str = "-count";
    let uid: String = rule_uid(flow).chars().take(40 - SUFFIX.len()).collect();
    format!("{uid}{SUFFIX}")
}

/// The LogQL query counting a flow's failure events over `window_secs`.
pub fn loki_failures(flow: &CriticalFlow, window_secs: u64) -> String {
    count_events(flow, window_secs, "")
}

/// [`loki_failures`] without the ones of a target outside Locksmith.
pub fn loki_own_failures(flow: &CriticalFlow, window_secs: u64) -> String {
    count_events(flow, window_secs, " | error_type!~\"upstream_.*\"")
}

fn count_events(flow: &CriticalFlow, window_secs: u64, filter: &str) -> String {
    format!(
        "sum by ({ENV_LABEL}) (count_over_time({{service_name=~\".+\"}} | critical_flow=\"{id}\" | (detected_level=~\"critical|fatal\" or critical=\"true\"){filter} [{w}]))",
        id = flow.id,
        w = duration(window_secs)
    )
}

/// The PromQL share of failed runs over `window_secs`.
pub fn promql_ratio(flow: &CriticalFlow, window_secs: u64) -> String {
    let w = duration(window_secs);
    format!(
        "(sum by ({ENV_LABEL}) (increase({COUNTER}{{flow=\"{id}\",outcome=~\"failure|abandoned\"}}[{w}])) or (sum by ({ENV_LABEL}) (increase({COUNTER}{{flow=\"{id}\"}}[{w}])) * 0)) / sum by ({ENV_LABEL}) (increase({COUNTER}{{flow=\"{id}\"}}[{w}]))",
        id = flow.id
    )
}

/// The PromQL that is 1 when the flow had no `ok` run in `window_secs` while any flow ran.
pub fn promql_absent(flow: &CriticalFlow, window_secs: u64) -> String {
    let w = duration(window_secs);
    format!(
        "((sum by ({ENV_LABEL}) (increase({COUNTER}{{flow=\"{id}\",outcome=\"ok\"}}[{w}])) or (sum by ({ENV_LABEL}) (increase({COUNTER}[{w}])) * 0)) == bool 0) and on({ENV_LABEL}) (sum by ({ENV_LABEL}) (increase({COUNTER}[{w}])) > 0)",
        id = flow.id
    )
}

/// A Prometheus duration: whole hours, minutes or seconds.
fn duration(secs: u64) -> String {
    if secs.is_multiple_of(3600) {
        format!("{}h", secs / 3600)
    } else if secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// A share as a percentage with at most two decimals (0.05 is "5").
fn percent(share: f64) -> f64 {
    (share * 10_000.0).round() / 100.0
}

/// A YAML single-quoted scalar.
fn q(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// The provisioning file for `flows` (in the order given; [`crate::all`] is id order).
pub fn render<'a>(flows: impl IntoIterator<Item = &'a CriticalFlow>, ds: Datasources) -> String {
    let mut out = String::new();
    out.push_str(
        "# Generated by `cargo run -p ls-flows --bin flow-rules` from crates/ls-flows/src/catalog.rs.\n\
         # Do not edit: change the flow and regenerate. A test fails when this file is stale.\n\
         # Grafana alert-rule provisioning (apiVersion 1): one rule per critical flow, two for a share of runs.\n\
         apiVersion: 1\n\
         groups:\n",
    );
    let _ = writeln!(out, "  - orgId: 1");
    let _ = writeln!(out, "    name: critical-flows");
    let _ = writeln!(out, "    folder: {}", q(FOLDER));
    let _ = writeln!(out, "    interval: 1m");
    out.push_str("    rules:\n");
    let mut skipped = Vec::new();
    for f in flows {
        if !rule(&mut out, f, ds) {
            skipped.push(f.id);
        }
    }
    if !skipped.is_empty() {
        let _ = writeln!(
            out,
            "# No Grafana rule (Sentry alerts on these console flows): {}",
            skipped.join(", ")
        );
    }
    out
}

/// What differs between one rule and the next.
struct Rule {
    uid: String,
    datasource: &'static str,
    expr: String,
    range: u64,
    /// Fires above this.
    threshold: f64,
    summary: String,
    description: String,
}

/// Appends the flow's rules; false when it has no Grafana rule.
fn rule(out: &mut String, f: &CriticalFlow, ds: Datasources) -> bool {
    match f.trigger {
        Trigger::EveryFailure => write_rule(
            out,
            f,
            Rule {
                uid: rule_uid(f),
                datasource: ds.loki,
                expr: loki_failures(f, 300),
                range: 300,
                threshold: 0.0,
                summary: format!("[{}] {} failing", f.priority.as_str(), f.id),
                description: format!(
                    "{} failed. Any single failure alerts. The failure event in Loki holds the error, its cause chain and the stack trace: {{service_name=~\".+\"}} | critical_flow=\"{}\".",
                    f.name, f.id
                ),
            },
        ),
        Trigger::Ratio {
            above,
            window_secs,
            or_at_least,
        } => {
            write_rule(
                out,
                f,
                Rule {
                    uid: rule_uid(f),
                    datasource: ds.prometheus,
                    expr: promql_ratio(f, window_secs),
                    range: window_secs,
                    threshold: above,
                    summary: format!(
                        "[{}] {} failing above {}%",
                        f.priority.as_str(),
                        f.id,
                        percent(above)
                    ),
                    description: format!(
                        "More than {}% of {} runs failed over {}. The failure events in Loki hold each error: {{service_name=~\".+\"}} | critical_flow=\"{}\".",
                        percent(above),
                        f.name.to_lowercase(),
                        duration(window_secs),
                        f.id
                    ),
                },
            );
            let Failures { count, window_secs } = or_at_least;
            write_rule(
                out,
                f,
                Rule {
                    uid: count_rule_uid(f),
                    datasource: ds.loki,
                    expr: loki_own_failures(f, window_secs),
                    range: window_secs,
                    // The rule fires above its threshold.
                    threshold: f64::from(count) - 1.0,
                    summary: format!(
                        "[{}] {} failed {count} times or more in {}",
                        f.priority.as_str(),
                        f.id,
                        duration(window_secs)
                    ),
                    description: format!(
                        "{} failed at least {count} times over {}, whatever share of the runs that is, without counting targets that were down. The failure events in Loki hold each error: {{service_name=~\".+\"}} | critical_flow=\"{}\".",
                        f.name,
                        duration(window_secs),
                        f.id
                    ),
                },
            );
        }
        Trigger::Absent { window_secs } => write_rule(
            out,
            f,
            Rule {
                uid: rule_uid(f),
                datasource: ds.prometheus,
                expr: promql_absent(f, window_secs),
                range: window_secs,
                threshold: 0.0,
                summary: format!(
                    "[{}] {} has not succeeded in {}",
                    f.priority.as_str(),
                    f.id,
                    duration(window_secs)
                ),
                description: format!(
                    "{} has not succeeded in {} while the service is running. Failed runs, if any, are in Loki: {{service_name=~\".+\"}} | critical_flow=\"{}\".",
                    f.name,
                    duration(window_secs),
                    f.id
                ),
            },
        ),
        Trigger::SentryIssue => return false,
    }
    true
}

fn write_rule(out: &mut String, f: &CriticalFlow, rule: Rule) {
    let Rule {
        uid,
        datasource,
        expr,
        range,
        threshold,
        summary,
        description,
    } = rule;
    let _ = writeln!(out, "      - uid: {uid}");
    let _ = writeln!(out, "        title: {}", q(&summary));
    out.push_str("        condition: C\n");
    out.push_str("        data:\n");
    out.push_str("          - refId: A\n");
    out.push_str("            relativeTimeRange:\n");
    let _ = writeln!(out, "              from: {range}");
    out.push_str("              to: 0\n");
    let _ = writeln!(out, "            datasourceUid: {datasource}");
    out.push_str("            model:\n");
    out.push_str("              refId: A\n");
    let _ = writeln!(out, "              expr: {}", q(&expr));
    out.push_str("              instant: true\n");
    out.push_str("              range: false\n");
    out.push_str("              queryType: instant\n");
    out.push_str("          - refId: B\n");
    out.push_str("            datasourceUid: __expr__\n");
    out.push_str("            model:\n");
    out.push_str("              refId: B\n");
    out.push_str("              type: reduce\n");
    out.push_str("              expression: A\n");
    out.push_str("              reducer: last\n");
    out.push_str("              settings:\n");
    out.push_str("                mode: dropNN\n");
    out.push_str("          - refId: C\n");
    out.push_str("            datasourceUid: __expr__\n");
    out.push_str("            model:\n");
    out.push_str("              refId: C\n");
    out.push_str("              type: threshold\n");
    out.push_str("              expression: B\n");
    out.push_str("              conditions:\n");
    out.push_str("                - evaluator:\n");
    out.push_str("                    type: gt\n");
    let _ = writeln!(out, "                    params: [{threshold}]");
    // No data means no failures (or no traffic): never an alert by itself.
    out.push_str("        noDataState: OK\n");
    out.push_str("        execErrState: Error\n");
    out.push_str("        for: 0s\n");
    out.push_str("        labels:\n");
    let _ = writeln!(out, "          flow: {}", q(f.id));
    let _ = writeln!(out, "          priority: {}", f.priority.as_str());
    let _ = writeln!(out, "          runbook: {}", q(f.runbook));
    out.push_str("        annotations:\n");
    let _ = writeln!(out, "          summary: {}", q(&summary));
    let _ = writeln!(out, "          description: {}", q(&description));
    let _ = writeln!(
        out,
        "          runbook_url: {}",
        q(&format!(
            "https://github.com/locksmith-hq/locksmith/blob/main/{}",
            f.runbook
        ))
    );
    out.push_str("        isPaused: false\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{AUDIT_CHECKPOINT, GATEWAY_RELAY, SECRET_READ};

    #[test]
    fn durations_use_the_largest_whole_unit() {
        assert_eq!(duration(300), "5m");
        assert_eq!(duration(25 * 3600), "25h");
        assert_eq!(duration(90), "90s");
    }

    #[test]
    fn every_failure_is_a_loki_rule_on_the_flow() {
        let out = render([&SECRET_READ], Datasources::LOCAL);
        assert!(out.contains("uid: lsflow-secret-read"), "{out}");
        assert!(out.contains("datasourceUid: loki"), "{out}");
        assert!(out.contains(r#"critical_flow="secret.read""#), "{out}");
        assert!(out.contains("priority: P1"), "{out}");
        assert!(
            out.contains("runbook: 'docs/runbooks/secret.read.md'"),
            "{out}"
        );
    }

    #[test]
    fn ratio_is_a_promql_share_with_its_threshold() {
        let out = render([&GATEWAY_RELAY], Datasources::LOCAL);
        assert!(out.contains("datasourceUid: prometheus"), "{out}");
        assert!(
            out.contains(r#"outcome=~"failure|abandoned"}[5m]"#),
            "{out}"
        );
        assert!(out.contains("params: [0.05]"), "{out}");
    }

    /// The share cannot see a failure that is the first thing a process counts, so a fixed number of failure
    /// events alerts next to it, from the log and not from the counter.
    #[test]
    fn a_share_also_fires_on_a_fixed_number_of_failures() {
        let out = render([&GATEWAY_RELAY], Datasources::LOCAL);
        assert_eq!(out.matches("      - uid:").count(), 2, "{out}");
        let at = out
            .find("uid: lsflow-gateway-relay-count")
            .expect("the count rule");
        let (share, count) = out.split_at(at);
        assert!(!share.contains("datasourceUid: loki"), "{share}");
        assert!(count.contains("datasourceUid: loki"), "{count}");
        assert!(!count.contains(COUNTER), "{count}");
        assert!(
            count.contains(r#"critical_flow="gateway.relay""#),
            "{count}"
        );
        assert!(
            count.contains(r#" | error_type!~"upstream_.*" [30m]))'"#),
            "{count}"
        );
        assert!(count.contains("from: 1800"), "{count}");
        // Above 4 is 5 or more.
        assert!(
            count.contains("type: gt\n                    params: [4]"),
            "{count}"
        );
        assert!(
            count.contains("title: '[P1] gateway.relay failed 5 times or more in 30m'"),
            "{count}"
        );
        assert!(count.contains("priority: P1"), "{count}");
        assert!(
            count.contains("runbook: 'docs/runbooks/gateway.relay.md'"),
            "{count}"
        );
    }

    #[test]
    fn absent_needs_traffic_and_no_ok_run() {
        let expr = promql_absent(&AUDIT_CHECKPOINT, 25 * 3600);
        assert!(expr.contains(r#"outcome="ok"}[25h]"#), "{expr}");
        assert!(
            expr.contains("and on(deployment_environment_name)"),
            "{expr}"
        );
    }

    #[test]
    fn every_query_keeps_the_environment() {
        let out = render(crate::all(), Datasources::LOCAL);
        for line in out.lines().filter(|l| l.trim_start().starts_with("expr:")) {
            assert!(
                line.contains("sum by (deployment_environment_name)"),
                "{line}"
            );
            assert!(
                !line.contains("sum(") && !line.contains("vector(0)"),
                "{line}"
            );
        }
    }

    #[test]
    fn sentry_flows_get_no_grafana_rule() {
        let out = render(crate::all(), Datasources::LOCAL);
        assert!(!out.contains("lsflow-console-secret-reveal"), "{out}");
        assert!(out.contains("console.secret_reveal"), "{out}");
    }

    #[test]
    fn uids_are_unique_and_short() {
        let uids: std::collections::BTreeSet<_> = crate::all()
            .flat_map(|f| [rule_uid(f), count_rule_uid(f)])
            .collect();
        assert_eq!(uids.len(), 2 * crate::all().count());
        assert!(uids.iter().all(|u| u.len() <= 40));
    }

    #[test]
    fn a_job_that_stopped_succeeding_says_for_how_long() {
        static NIGHTLY: CriticalFlow = CriticalFlow {
            id: "backup.nightly",
            name: "Back up",
            priority: crate::Priority::P2,
            trigger: Trigger::Absent {
                window_secs: 26 * 3600,
            },
            runbook: "docs/runbooks/backup.nightly.md",
        };
        let out = render([&NIGHTLY], Datasources::LOCAL);
        let title = "title: '[P2] backup.nightly has not succeeded in 26h'";
        assert!(out.contains(title), "{out}");
        assert!(out.contains("from: 93600"), "{out}");
        assert!(out.contains("params: [0]"), "{out}");
    }
}
