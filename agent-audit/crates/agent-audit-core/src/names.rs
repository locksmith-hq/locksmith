//! What the lines of a recording can be found by: the names of the sites its agent reached, the files it changed, the
//! commands it ran and the files with secrets it read. The desktop app searches the recordings
//! on the computer with it (`apps/desktop/src-tauri/src/recordings`), and includes only this file, so it uses nothing of
//! the rest. A server that keeps recordings can find the same.
//!
//! The kinds are those of the app's `recordings-model.ts`, so that what a search finds can be seen in the recording.

use std::collections::BTreeMap;

use serde_json::Value;

pub const SITE: &str = "site";
pub const FILE: &str = "file";
pub const COMMAND: &str = "command";
/// A file with secrets that was read, or refused.
pub const SECRET: &str = "secret";
/// A site that a secret was sent to.
pub const SENT: &str = "sent";
/// Something failed. It has no name.
pub const FAILED: &str = "failed";
pub const KINDS: [&str; 6] = [SITE, FILE, COMMAND, SECRET, SENT, FAILED];

/// The longest name, in characters. A longer one is found by its beginning.
const MOST_CHARS: usize = 500;
/// How often each name came, by kind.
pub type Found = BTreeMap<(&'static str, String), i64>;

/// What these lines can be found by.
pub fn found(lines: &str) -> Found {
    let mut all = Found::new();
    for line in lines.lines() {
        // The lines were checked as they arrived.
        let Ok(row) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        for name in names_of(&row) {
            *all.entry(name).or_default() += 1;
        }
    }
    all
}

/// The same of one line.
pub fn names_of(row: &Value) -> Vec<(&'static str, String)> {
    let short = |(kind, name): (&'static str, String)| {
        let name: String = name
            .chars()
            .filter(|c| !c.is_control())
            .take(MOST_CHARS)
            .collect();
        (kind == FAILED || !name.is_empty()).then_some((kind, name))
    };
    names(row).into_iter().filter_map(short).collect()
}

fn names(row: &Value) -> Vec<(&'static str, String)> {
    let text = |key: &str| row[key].as_str().unwrap_or("");
    let file = |path: &str| match changed(path) {
        Some(p) => vec![(FILE, p)],
        None => vec![],
    };
    match text("do") {
        "connect" | "send" => {
            let (host, to) = (text("host"), text("to"));
            // What is on this computer, its own name server included, is no site.
            let near = to.starts_with("unix:") || to.starts_with("address family ") || here(to);
            if near {
                return vec![];
            }
            vec![(SITE, site(if host.is_empty() { to } else { host }))]
        }
        "content" if text("of") == "sent" => {
            let holds = row["holds"].as_array().is_some_and(|h| !h.is_empty());
            // What a program sends to another one here has not left the computer.
            if holds && !here(text("name")) && !only_the_time(row) {
                vec![(SENT, site(text("name")))]
            } else {
                vec![]
            }
        }
        // Writing and saving are one thing, so `saved` does not count again.
        "create" | "open_write" | "delete" | "mkdir" | "rmdir" | "link" | "symlink" | "mknod"
        | "change" => file(text("path")),
        "many_files"
            if ["files", "deleted", "other"]
                .iter()
                .any(|n| row[*n].as_u64() > Some(0)) =>
        {
            file(text("path"))
        }
        "rename" => [file(text("from")), file(text("path"))].concat(),
        "secret_read" => vec![(SECRET, text("path").to_owned())],
        "args" => {
            let args: Vec<&str> = row["args"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            vec![(COMMAND, command(&args))]
        }
        "end" if row["code"].as_i64() != Some(0) || row["signal"].as_u64().unwrap_or(0) != 0 => {
            vec![(FAILED, String::new())]
        }
        "answer" if row["ok"] == Value::Bool(false) => vec![(FAILED, String::new())],
        _ => vec![],
    }
}

/// Chrome asks Google for the time with two numbers it makes up for that request, one of them the checksum of nothing. A
/// recorder from before 2026-12-31 could take that for a secret from a file, and the mark stays in what it recorded. This
/// can go once those recordings are gone, 30 days later. The window does the same (`onlyTheTime`).
fn only_the_time(row: &Value) -> bool {
    /// 2026-12-31, in nanoseconds since 1970.
    const FIXED: u64 = 1_798_675_200_000_000_000;
    let text = |key: &str| row[key].as_str().unwrap_or("");
    let asked = text("text");
    row["t"].as_u64().is_some_and(|t| t < FIXED)
        && text("name").starts_with("clients2.google.com:80")
        && asked.starts_with("GET /time/1/current?")
        // What was cut off could have held one.
        && !asked.ends_with('…')
        && !asked
            .split(['?', '&', ' ', '\r', '\n'])
            .filter(|p| !p.starts_with("cup2key=") && !p.starts_with("cup2hreq="))
            .any(|p| p.contains("[REDACTED]"))
}

/// Whether the other side is this computer. Its address says so: the name beside that is the program's own word.
pub fn here(name: &str) -> bool {
    let address = name
        .rsplit_once(" (")
        .map_or(name, |(_, a)| a.trim_end_matches(')'));
    if address == "::1" || address.starts_with("[::1]") {
        return true;
    }
    let ip = address.split(':').next().unwrap_or_default();
    if ip.eq_ignore_ascii_case("localhost") {
        return true;
    }
    ip.parse::<std::net::Ipv4Addr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// `api.example.com (192.0.2.1:443)` and `api.example.com:443` are one site.
pub fn site(name: &str) -> String {
    let host = name.split(" (").next().unwrap_or(name);
    host.strip_suffix(":443").unwrap_or(host).to_owned()
}

/// The file as a reader knows it, or `None` for one that the system or the agent keeps for itself.
fn changed(path: &str) -> Option<String> {
    const FOLDERS: [&str; 9] = [
        "claude", "codex", "gemini", "cursor", "cline", "copilot", "kiro", "windsurf", "devin",
    ];
    // Devices, and what macOS keeps for the programs that run.
    const SYSTEM: [&str; 9] = [
        "/dev/",
        "/proc/",
        "/tmp/claude-",
        "/private/tmp/claude-",
        "/private/var/folders/",
        "/private/var/db/",
        "/var/folders/",
        "/System/",
        "/Library/Caches/",
    ];
    let own = SYSTEM.iter().any(|p| path.starts_with(p))
        || path
            .strip_prefix("/Users/")
            .and_then(|p| p.split_once('/'))
            .is_some_and(|(_, p)| p.starts_with("Library/Caches/"))
        || FOLDERS
            .iter()
            .any(|f| {
                // Settings are written beside the old ones first: `.claude.json.tmp.1`, and `.claude.json.lock` meanwhile.
                let own = format!("/.{f}");
                path.match_indices(&own).any(|(at, _)| {
                    let rest = &path[at + own.len()..];
                    rest.is_empty() || rest.starts_with('/') || rest.starts_with(".json")
                })
            })
        || path.contains("/cc-socks/")
        // Git writes its list anew also when it is only asked what changed, as agents do when they start.
        || path.ends_with("/.git/index")
        || path.ends_with("/.git/index.lock")
        || path.contains("/locksmith/calls/")
        // What npm keeps for itself.
        || path.contains("/.npm/_");
    if own {
        return None;
    }
    // Git's own files say nothing one by one, and neither do those of installed packages.
    Some(match path.find("/.git/") {
        Some(at) => path[..at + "/.git".len()].to_owned(),
        None => packages(path).unwrap_or(path).to_owned(),
    })
}

/// A library about tokens is none: package managers keep whole ones in their cache.
fn is_code(name: &str) -> bool {
    [
        ".py", ".pyc", ".pyi", ".js", ".mjs", ".cjs", ".ts", ".map", ".rs", ".go", ".rb", ".so",
    ]
    .iter()
    .any(|e| name.ends_with(e))
}

/// Secrets in the folders of the system: a program can hide its environment and passwords nowhere better than there.
pub(crate) fn telling(path: &str) -> bool {
    let low = path.replace('\\', "/").to_ascii_lowercase();
    low.starts_with("/etc/ssl/private/")
        || low.contains("/.cache/")
            && low.rsplit('/').next().is_some_and(|n| {
                (n.starts_with("token") || n.starts_with("credentials")) && !is_code(n)
            })
        || low.starts_with("/proc/") && low.ends_with("/environ")
        || low.starts_with("/run/secrets/")
        || low.contains("/keychains/")
}

/// Folders of installed packages, and what package managers and other tools keep to be quicker.
const PACKAGES: &[&str] = &[
    "/node_modules/",
    "/site-packages/",
    "/dist-packages/",
    "/__pycache__/",
    "/.cache/",
    "/.npm/",
    "/library/pnpm/",
    "/share/pnpm/",
    "/pnpm/store/",
    "/.pnpm-store/",
    "/.yarn/",
    "/.bun/install/",
    "/.cargo/registry/",
    "/.cargo/git/",
    "/.rustup/",
    "/go/pkg/mod/",
    "/.m2/repository/",
    "/.gradle/caches/",
    "/library/caches/",
    "/.git/objects/",
    "/appdata/local/microsoft/",
    "/.nvm/versions/",
    "/.pyenv/versions/",
];

/// Files that belong to the system or to installed packages: every program reads hundreds of them, and none is about
/// what the agent does.
pub fn routine(path: &str) -> bool {
    routine_folder(path).is_some() || packages(path).is_some()
}

/// The folder of the system that a [`routine`] file is in.
pub fn routine_folder(path: &str) -> Option<&str> {
    const SYSTEM: &[&str] = &[
        "/usr/",
        "/lib/",
        "/lib64/",
        "/bin/",
        "/sbin/",
        "/proc/",
        "/sys/",
        "/dev/",
        "/run/",
        "/nix/store/",
        "/snap/",
        "/system/",
        "/library/",
        "/opt/homebrew/",
        "/private/var/db/",
        "/etc/ld.so",
        "/etc/ssl/",
        "/etc/alternatives/",
        "/etc/nsswitch.conf",
        "/etc/host.conf",
        "/etc/gai.conf",
        "/etc/locale",
        "/etc/localtime",
        "c:/windows/",
        "c:/program files/",
        "c:/program files (x86)/",
    ];
    let low = plain(path)?;
    let folder = SYSTEM.iter().find(|s| low.starts_with(**s))?;
    // Every one of these is ASCII, so it ends at the same place in the name as it was told.
    path.get(..folder.trim_end_matches('/').len())
}

/// The folder of installed packages, or of what a tool keeps to be quicker, that this file is in: the outermost one.
pub fn packages(path: &str) -> Option<&str> {
    let low = plain(path)?;
    let end = |folder: &&str| Some(low.find(*folder)? + folder.len() - 1);
    path.get(..PACKAGES.iter().filter_map(end).min()?)
}

/// As the lists above write it, or `None` when the name tells of a secret.
fn plain(path: &str) -> Option<String> {
    (!telling(path)).then(|| path.replace('\\', "/").to_ascii_lowercase())
}

/// The file that this line says was read, as [`changed`] knows it, or `None` when it is another line or a file that says
/// nothing about the work: one of the system, of an installed package or of Git, or one that the agent keeps for itself.
pub fn was_read(row: &Value) -> Option<String> {
    let read = match row["do"].as_str()? {
        "read" => true,
        "secret_read" => row["refused"] != Value::Bool(true),
        _ => false,
    };
    let path = row["path"].as_str()?;
    if !read || routine(path) || path.contains("/.git/") {
        return None;
    }
    changed(path)
}

/// The command as it was asked for: agents put it inside a longer one that sets their shell up.
fn command(args: &[&str]) -> String {
    let shell = args.first().is_some_and(|a| {
        matches!(
            a.rsplit('/').next().unwrap_or(a),
            "sh" | "bash" | "zsh" | "dash"
        )
    });
    let script = args
        .iter()
        .position(|a| matches!(*a, "-c" | "-lc"))
        .filter(|_| shell)
        .map(|at| &args[at + 1..]);
    let words = match script {
        Some(["-l", rest @ ..]) => rest,
        Some(rest) if !rest.is_empty() => rest,
        _ => args,
    };
    let text = words.join(" ");
    if !text.contains("shell-snapshots") {
        return text;
    }
    let Some((_, asked)) = text.split_once("eval '") else {
        return text;
    };
    let asked = asked.replace("'\\''", "\u{1}").replace("'\"'\"'", "\u{1}");
    asked
        .split('\'')
        .next()
        .unwrap_or_default()
        .replace('\u{1}', "'")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn of(row: Value) -> Vec<(&'static str, String)> {
        found(&row.to_string()).into_keys().collect()
    }

    #[test]
    fn a_file_that_was_read_is_told_unless_every_program_reads_it() {
        let read = |did: &str, path: &str| was_read(&json!({ "do": did, "path": path }));
        assert_eq!(read("read", "/p/a.ts").as_deref(), Some("/p/a.ts"));
        assert_eq!(read("secret_read", "/p/.env").as_deref(), Some("/p/.env"));
        for own in [
            "/usr/lib/a.so",
            "/p/node_modules/a.js",
            "/p/.git/HEAD",
            "/h/.claude/a",
        ] {
            assert_eq!(read("read", own), None, "{own}");
        }
        assert_eq!(read("open_write", "/p/a.ts"), None);
        let refused = json!({ "do": "secret_read", "path": "/p/.env", "refused": true });
        assert_eq!(was_read(&refused), None);
    }

    #[test]
    fn a_site_goes_by_its_name_and_the_computer_itself_is_none() {
        let site = |to: &str, host: &str| of(json!({ "do": "connect", "to": to, "host": host }));
        assert_eq!(
            site("192.0.2.1:443", "a.test"),
            [(SITE, "a.test".to_owned())]
        );
        assert_eq!(site("192.0.2.1:443", ""), [(SITE, "192.0.2.1".to_owned())]);
        assert!(site("unix:/run/x", "").is_empty());
        for near in ["127.0.0.53:53", "127.0.0.1:5432", "[::1]:80"] {
            assert!(
                site(near, "").is_empty() && site(near, "a.test").is_empty(),
                "{near}"
            );
        }
        // The name is the program's own word, so it does not make another computer this one.
        assert_eq!(site("192.0.2.1:443", "localhost").len(), 1);
        let sent = json!({ "do": "content", "of": "sent", "name": "a.test (192.0.2.1:443)", "text": "hello", "holds": ["/p/.env"] });
        assert_eq!(of(sent), [(SENT, "a.test".to_owned())]);
        assert!(
            of(json!({ "do": "content", "of": "sent", "name": "a.test", "text": "hello" }))
                .is_empty()
        );
    }

    #[test]
    fn a_secret_sent_to_this_computer_has_not_left_it() {
        let sent = |name: &str| {
            !of(json!({ "do": "content", "of": "sent", "name": name, "holds": ["/p/.env"] }))
                .is_empty()
        };
        for near in [
            "127.0.0.1:4566",
            "localhost:3000",
            "localhost:80 (127.0.0.1)",
            "a.test (127.0.0.2:443)",
            "[::1]:80",
            "a.test:80 (::1)",
        ] {
            assert!(!sent(near), "{near}");
        }
        // The address is what counts, whatever the program calls the other side.
        for far in [
            "localhost:80 (192.0.2.1)",
            "127.0.0.1:80 (192.0.2.1)",
            "127.0.0.1.evil.test:443",
            "[2001:db8::1]:443",
        ] {
            assert!(sent(far), "{far}");
        }
    }

    #[test]
    fn chrome_asking_for_the_time_sent_no_secret() {
        let sent = |t: u64, name: &str, text: &str| {
            !of(json!({ "t": t, "do": "content", "of": "sent", "name": name, "text": text, "holds": ["/p/.env"] }))
                .is_empty()
        };
        let old = 1_798_600_000_000_000_000;
        let google = "clients2.google.com:80 (192.0.2.1)";
        let asked = "GET /time/1/current?cup2key=9:[REDACTED]&cup2hreq=[REDACTED] HTTP/1.1\r\nHost: clients2.google.com\r\n\r\n";
        assert!(!sent(old, google, asked));
        assert!(sent(old + 100_000_000_000_000, google, asked));
        assert!(sent(old, "a.test:80 (192.0.2.1)", asked));
        assert!(sent(
            old,
            google,
            &asked.replace("Host: ", "Cookie: [REDACTED]\r\nHost: ")
        ));
        assert!(sent(old, google, &asked.replace("GET", "POST")));
        assert!(sent(old, google, &format!("{asked}…")));
    }

    #[test]
    fn a_changed_file_is_one_the_user_knows() {
        let wrote = |path: &str| of(json!({ "do": "open_write", "path": path }));
        assert_eq!(wrote("/p/a.ts"), [(FILE, "/p/a.ts".to_owned())]);
        assert_eq!(
            wrote("/p/.git/objects/ab/cd"),
            [(FILE, "/p/.git".to_owned())]
        );
        for own in [
            "/dev/null",
            "/Library/Caches/com.apple.aned/x",
            "/Users/a/Library/Caches/x/y",
            "/private/var/folders/zz/T/x",
            "/private/tmp/claude-501/x/tasks/a.output",
            "/home/a/.claude/todos/1",
            "/home/a/.claude",
            "/home/a/.claude.json",
            "/home/a/.claude.json.tmp.12.3",
            "/home/a/.claude.json.lock",
            "/tmp/cc-socks/12.sock",
            "/p/.git/index.lock",
            "/home/a/.npm/_logs/1-debug-0.log",
        ] {
            assert!(wrote(own).is_empty(), "{own}");
        }
        assert_eq!(wrote("/p/.claude.md").len(), 1);
        assert_eq!(
            of(json!({ "do": "rename", "from": "/p/a", "path": "/p/b" })),
            [(FILE, "/p/a".to_owned()), (FILE, "/p/b".to_owned())]
        );
        assert!(of(json!({ "do": "read", "path": "/p/a.ts" })).is_empty());
    }

    #[test]
    fn a_command_is_what_was_asked_for() {
        assert_eq!(command(&["npm", "test"]), "npm test");
        assert_eq!(command(&["/bin/bash", "-lc", "ls | wc"]), "ls | wc");
        assert_eq!(command(&["zsh", "-c", "-l", "ls"]), "ls");
        assert_eq!(
            command(&[
                "/bin/zsh",
                "-c",
                "source /h/.claude/shell-snapshots/s.sh && eval 'echo '\"'\"'hi'\"'\"' there' \\< /dev/null && pwd"
            ]),
            "echo 'hi' there"
        );
        assert_eq!(command(&["sh", "-c"]), "sh -c");
        assert_eq!(command(&["cc", "-c", "a.c"]), "cc -c a.c");
    }

    #[test]
    fn a_failure_is_one_however_it_ended() {
        for row in [
            json!({ "do": "end", "code": 1, "signal": 0 }),
            json!({ "do": "end", "code": 0, "signal": 9 }),
            json!({ "do": "answer", "ok": false }),
        ] {
            assert_eq!(of(row), [(FAILED, String::new())]);
        }
        assert!(of(json!({ "do": "end", "code": 0 })).is_empty());
        assert!(of(json!({ "do": "answer", "ok": null })).is_empty());
    }

    #[test]
    fn the_same_name_is_counted_and_a_long_one_cut() {
        let line = json!({ "do": "delete", "path": format!("/{}", "ü".repeat(600)) }).to_string();
        let all = found(&format!("{line}\nbroken\n{line}\n"));
        let ((_, name), times) = all.first_key_value().unwrap();
        assert_eq!((name.chars().count(), *times, all.len()), (500, 2, 1));
    }
}
