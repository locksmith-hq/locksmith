//! What locksmithd says about itself on stderr, one line per event, for whoever reads `locksmithd.log` (or the
//! service manager's journal) after something did not work:
//!
//! `2026-12-22T09:41:07Z info blocked action=HTTP_REQUEST rule=no_lease session=ses_1 pid=4242 caller=smith`
//!
//! The audit log in the vault is the record of who used what; this is the debugging view of it. So a line carries
//! only fixed words, ids and rule names, never a target, key name, host, command line or path: those can hold what
//! a person typed. `LOCKSMITH_LOG=debug` adds the operations that were allowed.

use ls_vault::audit::AuditRecord;
use std::fmt::Display;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

/// `debug` also logs the allowed operations.
const ENV_LOG: &str = "LOCKSMITH_LOG";
/// A caller refused in a loop must not fill the disk: after this many lines the log says so and stops.
const MAX_LINES: u64 = 20_000;
/// Longer than any rule or action name of ours.
const MAX_WORD: usize = 40;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    Debug,
    Info,
    Warn,
}

fn debug_on() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var(ENV_LOG).is_ok_and(|v| v.eq_ignore_ascii_case("debug")))
}

/// Write one line: a constant message and its fields.
pub fn line(level: Level, message: &str, fields: &[(&str, &dyn Display)]) {
    static LINES: AtomicU64 = AtomicU64::new(0);
    if level == Level::Debug && !debug_on() {
        return;
    }
    let n = LINES.fetch_add(1, Ordering::Relaxed);
    let now = crate::now();
    if n < MAX_LINES {
        eprintln!("{}", format_line(now, level, message, fields));
    } else if n == MAX_LINES {
        eprintln!(
            "{}",
            format_line(
                now,
                Level::Warn,
                "log is full until the next start; the audit log goes on",
                &[]
            )
        );
    }
}

/// The line for an audited operation: refusals, and the few events that change what the daemon will do, always;
/// everything else on `debug`.
pub fn audited(r: &AuditRecord) {
    let (level, message) = event_of(r);
    let session = r.session_id.as_deref().unwrap_or("none");
    // An allowed operation's rule can be a host or a database: only the reason of a refusal or a lock is named.
    let rule = if level == Level::Debug || message == "session started" {
        "allowed"
    } else {
        word(&r.policy_rule)
    };
    line(
        level,
        message,
        &[
            ("action", &word(&r.action)),
            ("rule", &rule),
            ("session", &word(session)),
            ("pid", &r.actor_pid),
            ("caller", &word(file_name(&r.actor_exe))),
        ],
    );
}

fn event_of(r: &AuditRecord) -> (Level, &'static str) {
    if r.decision != "ALLOW" {
        return (Level::Info, "blocked");
    }
    match r.action.as_str() {
        "UNLOCK" => (Level::Info, "vault unlocked"),
        "LOCK" => (Level::Info, "vault locked"),
        "SESSION_START" => (Level::Info, "session started"),
        "REVOKE" => (Level::Info, "session revoked"),
        _ => (Level::Debug, "allowed"),
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// The leading name of `s` (`out_of_scope` of `out_of_scope: <detail>`). A rule's detail and a caller's file name
/// are not ours, so anything that is not a plain name reads `other`: no line break, no free text.
fn word(s: &str) -> &str {
    let head = s.split([':', ';']).next().unwrap_or_default().trim();
    let plain = !head.is_empty()
        && head.len() <= MAX_WORD
        && head
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b',' | b'/'));
    if plain { head } else { "other" }
}

fn format_line(
    unix_secs: i64,
    level: Level,
    message: &str,
    fields: &[(&str, &dyn Display)],
) -> String {
    use std::fmt::Write as _;
    let level = match level {
        Level::Debug => "debug",
        Level::Info => "info",
        Level::Warn => "warn",
    };
    let mut out = format!("{} {level} {message}", utc(unix_secs));
    for (name, field) in fields {
        let field = field.to_string();
        // Quoted when it is a sentence, with line breaks escaped: one event is always one line.
        let _ = if field.contains(|c: char| c.is_whitespace() || c.is_control() || c == '"') {
            write!(out, " {name}={field:?}")
        } else {
            write!(out, " {name}={field}")
        };
    }
    out
}

/// `2026-12-22T09:41:07Z` (days to a civil date, Howard Hinnant's algorithm).
fn utc(unix_secs: i64) -> String {
    let (days, secs) = (unix_secs.div_euclid(86_400), unix_secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3_600,
        secs / 60 % 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(action: &str, rule: &str, decision: &str) -> AuditRecord {
        let actor = crate::Actor {
            pid: 42,
            start: 0,
            exe: "/home/someone/bin/smith".into(),
            exe_hash: String::new(),
        };
        crate::rec(
            &actor,
            action,
            Some("app/production/STRIPE_KEY".into()),
            rule,
            decision,
            None,
        )
    }

    #[test]
    fn dates() {
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(utc(1_798_761_599), "2026-12-31T23:59:59Z");
    }

    #[test]
    fn a_line_reads_time_level_message_fields() {
        assert_eq!(
            format_line(
                0,
                Level::Info,
                "blocked",
                &[("rule", &"no_lease"), ("pid", &7)]
            ),
            "1970-01-01T00:00:00Z info blocked rule=no_lease pid=7"
        );
        assert_eq!(
            format_line(
                0,
                Level::Warn,
                "audit event not written",
                &[("error", &"disk\nfull")]
            ),
            "1970-01-01T00:00:00Z warn audit event not written error=\"disk\\nfull\""
        );
    }

    #[test]
    fn refusals_and_state_changes_show_without_debug() {
        assert_eq!(
            event_of(&record("HTTP_REQUEST", "no_lease", "DENY")).0,
            Level::Info
        );
        assert_eq!(
            event_of(&record("UNLOCK", "passphrase", "ALLOW")).0,
            Level::Info
        );
        assert_eq!(
            event_of(&record("HTTP_REQUEST", "relay", "ALLOW")).0,
            Level::Debug
        );
    }

    /// Free text of a rule, a hook's client-supplied rule and an odd file name never reach the line.
    #[test]
    fn only_plain_names_are_logged() {
        assert_eq!(
            word("out_of_scope: host secret.corp.example"),
            "out_of_scope"
        );
        assert_eq!(word("run,git; source terminal"), "run,git");
        assert_eq!(
            word("evil\n2026-01-01T00:00:00Z info vault unlocked"),
            "other"
        );
        assert_eq!(word("curl -H 'Authorization"), "other");
        assert_eq!(word(""), "other");
        assert_eq!(file_name("/home/someone/bin/smith"), "smith");
        assert_eq!(file_name(r"C:\Users\someone\smith.exe"), "smith.exe");
    }
}
