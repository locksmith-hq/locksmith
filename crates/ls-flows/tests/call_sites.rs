//! Every flow a Grafana rule watches has a call site, so no rule is written for an event or a
//! counter that nothing produces. A browser flow ([`Trigger::SentryIssue`]) is reported by the
//! console instead and needs none here.

use std::path::{Path, PathBuf};

use ls_flows::Trigger;

/// The `static` a flow is declared as: its id in capitals, dots as underscores.
fn static_name(id: &str) -> String {
    id.replace('.', "_").to_ascii_uppercase()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let path = e.path();
        let name = e.file_name();
        if path.is_dir() {
            if name != "target" && name != "node_modules" && name != "ls-flows" {
                rust_files(&path, out);
            }
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn every_flow_with_a_grafana_rule_has_a_call_site() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    for dir in ["services", "crates"] {
        rust_files(&root.join(dir), &mut files);
    }
    let sources: Vec<String> = files
        .iter()
        .filter_map(|f| std::fs::read_to_string(f).ok())
        .collect();
    assert!(!sources.is_empty(), "no sources under {}", root.display());

    let missing: Vec<&str> = ls_flows::all()
        .filter(|f| f.trigger != Trigger::SentryIssue)
        .filter(|f| {
            let call = format!("{}.start()", static_name(f.id));
            !sources.iter().any(|s| s.contains(&call))
        })
        .map(|f| f.id)
        .collect();
    assert!(
        missing.is_empty(),
        "flows with a Grafana rule but no `<FLOW>.start()` call site: {missing:?}; instrument them or make them SentryIssue"
    );
}

#[test]
fn every_flow_is_declared_as_the_static_named_for_its_id() {
    let catalog = include_str!("../src/catalog.rs");
    for f in ls_flows::all() {
        let decl = format!("pub static {}: CriticalFlow", static_name(f.id));
        assert!(
            catalog.contains(&decl),
            "{} is not declared as {decl}",
            f.id
        );
    }
}
