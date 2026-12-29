//! `smith hook <agent> <event>`: read the agent's hook JSON on stdin, decide with `ls_hooks`,
//! answer in the agent's format. Never starts the daemon (must stay fast); denials are audited.
//!
//! Several agents let the tool run when a hook times out or crashes (Copilot on a timeout; Devin
//! Desktop on any exit but 2), so the hook gives the agent's blocking reply itself when it cannot
//! decide in time or panics. Exactly one answer is ever written.

use crate::Fail;
use crate::daemon_vault::DaemonVault;
use ls_core::ExitCode;
use ls_hooks::adapters::{Out, cannot_decide, handle};
use std::io::{Read, Write};
use std::sync::Mutex;
use std::time::Duration;

const MAX_INPUT: u64 = 1 << 20;

/// Below the 10 s timeout `smith init` gives every agent's hook.
const DEADLINE: Duration = Duration::from_secs(7);

/// The exit code of the answer once one is written; a second writer (the watchdog or the panic
/// hook) stays silent and exits with that code.
static ANSWERED: Mutex<Option<u8>> = Mutex::new(None);

/// Write `out` unless an answer was already written. `None` when this call wrote it, else the
/// code of the answer already written.
fn answer(out: &Out) -> Option<u8> {
    let mut done = ANSWERED.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(code) = *done {
        return Some(code);
    }
    let (mut o, mut e) = (std::io::stdout(), std::io::stderr());
    let _ = o.write_all(out.stdout.as_bytes());
    let _ = e.write_all(out.stderr.as_bytes());
    let _ = o.flush();
    let _ = e.flush();
    *done = Some(out.code);
    None
}

/// Give the agent's blocking reply and exit (watchdog or panic hook).
fn block_and_exit(out: &Out, why: &str) -> ! {
    let note = Out {
        stderr: format!("Locksmith hook {why}\n{}", out.stderr),
        ..out.clone()
    };
    // When the main path already answered, exit with its code, so a denial still exits 2.
    let code = answer(&note).unwrap_or(out.code);
    std::process::exit(i32::from(code))
}

/// The watchdog deadline. `LOCKSMITH_HOOK_DEADLINE_MS` (for tests) can only shorten it, so an
/// environment the agent controls cannot push the hook past the agent's own timeout.
fn deadline() -> Duration {
    std::env::var("LOCKSMITH_HOOK_DEADLINE_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map_or(DEADLINE, |ms| Duration::from_millis(ms).min(DEADLINE))
}

/// Once the desktop app is gone, its hooks leave with it. The agent has its answer already. `now`: whoever removes the app
/// says so, and nothing is waited for.
pub fn leave(now: bool) {
    let exe = std::env::current_exe().ok();
    let Some(bin) = exe.as_deref().and_then(std::path::Path::parent) else {
        return;
    };
    if (now || ls_agents::leave::gone(bin))
        && let Some(home) = ls_agents::computer::Home::of_user()
    {
        ls_agents::leave::leave(&home, bin);
    }
}

pub fn run(agent: &str, event: &str) -> Result<ExitCode, Fail> {
    let Some(fallback) = cannot_decide(agent, event) else {
        return Err(Fail(
            ExitCode::Usage,
            format!(
                "unknown agent `{agent}` (claude-code, cursor, codex, gemini-cli, copilot, cline, opencode, kiro, windsurf)"
            ),
        ));
    };
    let on_panic = fallback.clone();
    std::panic::set_hook(Box::new(move |_| block_and_exit(&on_panic, "failed")));
    let wait = deadline();
    std::thread::spawn(move || {
        std::thread::sleep(wait);
        block_and_exit(&fallback, "timed out");
    });

    let mut buf = Vec::new();
    // Oversized or unreadable input is handled like malformed input: fail safe.
    let ok = std::io::stdin()
        .take(MAX_INPUT + 1)
        .read_to_end(&mut buf)
        .is_ok()
        && buf.len() as u64 <= MAX_INPUT;
    let input = if ok {
        String::from_utf8(buf).unwrap_or_default()
    } else {
        String::new()
    };
    let vault = DaemonVault::default();
    let h = handle(agent, event, &input, &vault).expect("agent checked above");
    vault.audit(agent, event, &h.decision, &h.target);
    if let ls_hooks::Decision::Deny {
        kept: Some(what), ..
    } = &h.decision
    {
        crate::blocked::note(what, ls_hooks::adapters::conversation(&input).as_deref());
        ls_hooks::refused::Log::at(&ls_core::config_dir()).add(agent, what);
    }
    if answer(&h.out).is_some() {
        // The watchdog answered first and is exiting the process.
        loop {
            std::thread::park();
        }
    }
    // Exit 2 is the blocking code for Claude Code and Codex; it equals ExitCode::Usage.
    Ok(if h.out.code == 2 {
        ExitCode::Usage
    } else {
        ExitCode::Ok
    })
}
