//! The open program: nothing is added to it (`beside.rs`).
use std::process::ExitCode;

fn main() -> ExitCode {
    locksmith_agent_audit::main(&locksmith_agent_audit::beside::Nothing)
}
