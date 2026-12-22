//! Writes the critical flows' generated file from the registry:
//! `infra/observability/rules/critical-flows.yaml`, the Grafana alert rules, provisioned into the
//! local `lgtm` Grafana and any on-premise Grafana.
//!
//! Run from anywhere in the repository: `cargo run -p ls-flows --bin flow-rules`. With `--check`
//! it writes nothing and exits 1 when the file is stale.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn main() -> ExitCode {
    let check = std::env::args().skip(1).any(|a| a == "--check");
    let flows: Vec<_> = ls_flows::all().collect();
    if let Err(problems) = ls_flows::validate(flows.iter().copied()) {
        for p in problems {
            eprintln!("flow-rules: {p}");
        }
        return ExitCode::FAILURE;
    }
    let rel = ls_flows::rules::RULES_PATH;
    let text = ls_flows::rules::render(flows.iter().copied(), ls_flows::rules::Datasources::LOCAL);
    let path = root().join(rel);
    if std::fs::read_to_string(&path).unwrap_or_default() == text {
        println!("flow-rules: {rel} is up to date");
        return ExitCode::SUCCESS;
    }
    if check {
        eprintln!("flow-rules: {rel} is stale; run `cargo run -p ls-flows --bin flow-rules`");
        return ExitCode::FAILURE;
    }
    if let Some(dir) = path.parent()
        && let Err(e) = std::fs::create_dir_all(dir)
    {
        eprintln!("flow-rules: cannot create the folder of {rel}: {e}");
        return ExitCode::FAILURE;
    }
    if let Err(e) = std::fs::write(&path, text) {
        eprintln!("flow-rules: cannot write {rel}: {e}");
        return ExitCode::FAILURE;
    }
    println!("flow-rules: wrote {rel}");
    ExitCode::SUCCESS
}
