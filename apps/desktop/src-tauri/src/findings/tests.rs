//! Scans of a made-up home folder, and moves to a server on this computer.

use super::blocks::{Blocked, Now};
use super::*;
use crate::session::tests::Server;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ls_envelope::{
    Binding, DataKey, Header, KeyId, Purpose, SealKeySigner, SealPrivateKey, SecretKey32,
    open_dek_hpke, open_version, seal_key_message,
};
use std::sync::atomic::{AtomicU32, Ordering};

mod kept;
mod moves;

use kept::*;
use moves::*;

/// A home folder that is deleted at the end.
struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ls-findings-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir.canonicalize().unwrap())
    }
    fn write(&self, path: &str, text: &str) {
        let p = self.0.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    fn read(&self, path: &str) -> String {
        std::fs::read_to_string(self.0.join(path)).unwrap()
    }
    fn scan(&self) -> Scan {
        let mut s = Scan::default();
        s.run(&self.0);
        s
    }
    fn found(&self) -> Vec<(String, usize)> {
        let report = self.scan().report(&self.0);
        report
            .findings
            .into_iter()
            .map(|f| (f.file, f.lines[0]))
            .collect()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// Built at run time, so a scanner of this repository finds no key in it.
fn stripe() -> String {
    format!("sk_{}_{}", "live", "9aZ3kQ7mLw2Rb4XcV8tY1pNd")
}

#[test]
fn keys_are_found_where_they_are_kept_and_nowhere_else() {
    let home = Home::new();
    let line = format!("A=1\nSTRIPE_SECRET_KEY={}\n", stripe());
    for path in [
        ".zshrc",
        ".aws/credentials",
        "code/shop/.env",
        "code/shop/.cursor/mcp.json",
        "code/shop/infra/prod.tfvars",
    ] {
        home.write(path, &line);
    }
    for path in [
        "code/shop/.env.example",
        "code/shop/src/main.rs",
        "code/shop/node_modules/x/.env",
        ".cache/x/.env",
        "Library/x/.env",
        ".claude/projects/chat.jsonl",
    ] {
        home.write(path, &line);
    }
    let found = home.found();
    let files: Vec<_> = found.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(
        files,
        [
            "~/.aws/credentials",
            "~/.zshrc",
            "~/code/shop/.cursor/mcp.json",
            "~/code/shop/.env",
            "~/code/shop/infra/prod.tfvars",
        ]
    );
    assert!(found.iter().all(|(_, line)| *line == 2));
}

#[test]
fn a_file_the_recorder_does_not_watch_is_told_from_one_that_nobody_read() {
    let home = Home::new();
    let line = format!("STRIPE_SECRET_KEY={}\n", stripe());
    home.write(".aws/credentials", &line);
    home.write(".zshrc", &line);
    home.write("shop/.env", &line);
    let report = home.scan().report(&home.0);
    let watched: Vec<_> = (report.findings.iter())
        .map(|f| (f.file.as_str(), f.watched))
        .collect();
    assert_eq!(
        watched,
        [
            ("~/.aws/credentials", Watched::NotSignIn),
            ("~/.zshrc", Watched::No),
            ("~/shop/.env", Watched::Yes)
        ]
    );
}

#[test]
fn samples_ignored_places_and_binaries_are_left_alone() {
    let home = Home::new();
    let line = format!("K={}\n", stripe());
    home.write("a/.env", "K=sk_live_your_key_goes_here_1234\n");
    home.write("b/.git/HEAD", "");
    home.write("b/.locksmithignore", "local/\n");
    home.write("b/local/.env", &line);
    home.write("c/.env", &format!("\0{line}"));
    assert_eq!(home.found(), []);
    home.write("b/.env", &line);
    let report = home.scan().report(&home.0);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].repository.as_deref(), Some("b"));
}

#[test]
fn a_finding_says_how_sure_it_is_and_the_line_that_hides_it() {
    let home = Home::new();
    home.write("a/.git/HEAD", "");
    let password = format!("DB_PASSWORD={}{}\n", "vR8#kP2m", "Zq7!wT4x");
    home.write("a/web/.env", &format!("K={}\n{password}", stripe()));
    home.write("my code/.env", &format!("K={}\n", stripe()));
    let mut found = home.scan().report(&home.0).findings;
    assert_eq!(found.len(), 3);
    // A pattern ends at a space, so no line can name this file.
    assert!(found.pop().unwrap().ignore.is_none());
    assert_eq!([found[0].sure, found[1].sure], [true, false]);
    assert!(found.iter().all(|f| f.modified.is_some()));
    for left in [1, 0] {
        let hide = found.pop().unwrap().ignore.unwrap();
        assert_eq!(hide.file, "~/a/.locksmithignore");
        assert!(hide.line.starts_with("/web/.env "), "{}", hide.line);
        let ignore = home.0.join("a/.locksmithignore");
        let old = std::fs::read_to_string(&ignore).unwrap_or_default();
        std::fs::write(&ignore, format!("{old}{}\n", hide.line)).unwrap();
        assert_eq!(home.found().len(), left + 1);
    }
}

#[cfg(unix)]
#[test]
fn a_linked_profile_is_read_once_at_its_real_place() {
    let home = Home::new();
    home.write("dotfiles/zshrc", &format!("export K={}\n", stripe()));
    std::os::unix::fs::symlink(home.0.join("dotfiles/zshrc"), home.0.join(".zshrc")).unwrap();
    assert_eq!(home.found(), [("~/dotfiles/zshrc".to_owned(), 1)]);
}

#[test]
fn the_window_never_gets_the_key() {
    let home = Home::new();
    let key = stripe();
    home.write("a/.env", &format!("K={key} # was {key}\n"));
    home.write("a/.mcp.json", &format!("{{\"apiKey\": \"{key}\"}}"));
    home.write("a/b.env", &format!("{key}\n"));
    let json = serde_json::to_string(&home.scan().report(&home.0)).unwrap();
    assert!(json.contains("K=••••"), "{json}");
    assert!(!json.contains(&key[8..]), "{json}");
}

#[test]
fn the_lines_around_a_key_are_of_its_file_as_it_is_now() {
    let (home, text) = one_key();
    let mut scan = home.scan();
    let id = scan.findings[0].id;
    let json = serde_json::to_string(&scan.around(id).unwrap()).unwrap();
    assert!(json.contains("\"key\""), "{json}");
    assert!(!json.contains(&stripe()[8..]), "{json}");
    home.write("shop/.env", &format!("NEW=1\n{text}"));
    let e = scan.around(id).unwrap_err();
    assert!(e.message.contains("changed since the scan"));
    assert!(scan.around(id).is_ok(), "it was read again");
    assert!(scan.around(999).is_err());
}

#[test]
fn a_scan_is_kept_for_half_a_day() {
    let home = Home::new();
    let mut scan = home.scan();
    assert!(scan.is_fresh());
    assert!(!Scan::default().is_fresh());
    scan.at = SystemTime::now().checked_sub(FRESH);
    assert!(!scan.is_fresh());
}

impl Home {
    /// A scan that hears the hooks, as the app's does.
    fn hearing(&self) -> (Scan, Log) {
        let log = Log::at(&self.0.join("config"));
        let mut s = Scan {
            log: Some(log.clone()),
            ..Scan::default()
        };
        s.run(&self.0);
        (s, log)
    }
    fn path(&self, path: &str) -> String {
        self.0.join(path).to_str().unwrap().to_owned()
    }
    /// The file, the rule and the agent of each finding.
    fn shown(&self, s: &Scan) -> Vec<(String, &'static str, Option<String>)> {
        let of = |t: &LastBlock| {
            serde_json::to_value(t).unwrap()["agent"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        s.report(&self.0)
            .findings
            .iter()
            .map(|f| (f.file.clone(), f.rule, f.blocked.as_ref().map(of)))
            .collect()
    }
}

#[test]
fn a_key_an_agent_tried_to_read_is_added_and_says_which_agent() {
    let home = Home::new();
    let key = format!("STRIPE_KEY={}\n", stripe());
    home.write("shop/.env", &key);
    // A scan does not look in there.
    home.write("shop/vendor/.env", &key);
    let (mut s, log) = home.hearing();
    assert_eq!(
        home.shown(&s),
        [("~/shop/.env".into(), "stripe-live-key", None)]
    );
    assert!(!s.round(&home.0), "nothing happened");
    log.add("claude-code", &home.path("shop/.env"));
    log.add("codex", &home.path("shop/vendor/.env"));
    assert!(s.round(&home.0));
    let both = [
        (
            "~/shop/.env".into(),
            "stripe-live-key",
            Some("Claude Code".into()),
        ),
        (
            "~/shop/vendor/.env".into(),
            "stripe-live-key",
            Some("Codex".into()),
        ),
    ];
    assert_eq!(home.shown(&s), both);
    assert!(!s.round(&home.0), "it was heard already");
    // A new scan still knows.
    s.run(&home.0);
    assert_eq!(home.shown(&s), both);
    let text = serde_json::to_string(&s.report(&home.0)).unwrap();
    assert!(!text.contains(&stripe()));
}

#[test]
fn a_refused_file_without_a_known_key_is_no_finding() {
    let home = Home::new();
    home.write("shop/.env", "PIN=1234\n");
    let (mut s, log) = home.hearing();
    log.add("claude-code", &home.path("shop/.env"));
    log.add("codex", "the GitHub token");
    s.round(&home.0);
    assert!(home.shown(&s).is_empty());
    s.run(&home.0);
    assert!(home.shown(&s).is_empty());
    // When a key is put in it later, the refusals of that file are told with it.
    std::thread::sleep(Duration::from_millis(20));
    home.write("shop/.env", &format!("STRIPE_KEY={}\n", stripe()));
    log.add("codex", &home.path("shop/.env"));
    s.round(&home.0);
    let blocked = serde_json::to_value(&s.report(&home.0).findings[0].blocked).unwrap();
    assert_eq!(
        (&blocked["agent"], &blocked["times"]),
        (&"Codex".into(), &2.into())
    );
}

#[test]
fn hearing_the_hooks_reads_only_what_an_agent_tried() {
    let home = Home::new();
    home.write("shop/.env", "PORT=1\n");
    home.write("blog/.env", "PORT=1\n");
    let (mut s, log) = home.hearing();
    std::thread::sleep(Duration::from_millis(20));
    let key = format!("STRIPE_KEY={}\n", stripe());
    home.write("shop/.env", &key);
    home.write("blog/.env", &key);
    assert!(!s.hear(&home.0, &mut Vec::new()), "nothing new in the log");
    log.add("claude-code", &home.path("shop/.env"));
    assert!(s.hear(&home.0, &mut Vec::new()));
    let shop = (
        "~/shop/.env".into(),
        "stripe-live-key",
        Some("Claude Code".into()),
    );
    assert_eq!(home.shown(&s), [shop]);
}

#[test]
fn a_removed_key_is_gone_and_what_was_refused_stays_history() {
    let home = Home::new();
    home.write("shop/.env", &format!("STRIPE_KEY={}\nPORT=1\n", stripe()));
    let (mut s, log) = home.hearing();
    log.add("claude-code", &home.path("shop/.env"));
    s.round(&home.0);
    let id = s.report(&home.0).findings[0].id;
    std::thread::sleep(Duration::from_millis(20));
    assert!(s.remove_keys(&[id], &home.0).is_empty());
    assert_eq!(home.read("shop/.env"), "PORT=1\n");
    assert!(home.shown(&s).is_empty());
    s.run(&home.0);
    assert!(home.shown(&s).is_empty());
    assert_eq!(log.read().len(), 1);
}

#[test]
fn a_file_that_changes_is_read_again_by_itself() {
    let home = Home::new();
    home.write("shop/.env", "PORT=1\n");
    let mut s = home.scan();
    std::thread::sleep(Duration::from_millis(20));
    home.write("shop/.env", &format!("STRIPE_KEY={}\n", stripe()));
    assert!(s.round(&home.0));
    assert_eq!(s.report(&home.0).findings.len(), 1);
    std::fs::remove_file(home.0.join("shop/.env")).unwrap();
    assert!(s.round(&home.0));
    assert!(s.report(&home.0).findings.is_empty());
    assert!(!s.round(&home.0));
}

#[test]
fn a_line_anybody_wrote_opens_no_other_file() {
    let home = Home::new();
    home.write("notes.txt", &format!("STRIPE_KEY={}\n", stripe()));
    home.write("Documents/shop/.env", &format!("STRIPE_KEY={}\n", stripe()));
    std::fs::write(home.0.join("Documents/notes.txt"), "x").unwrap();
    let (_, log) = home.hearing();
    let mut s = Scan {
        log: Some(log.clone()),
        asked_about: &["Documents"],
        at: Some(SystemTime::now()),
        ..Scan::default()
    };
    for path in ["notes.txt", "Documents/notes.txt", "Documents/shop/.env"] {
        log.add("someone", &home.path(path));
    }
    s.round(&home.0);
    // Nor is a folder looked in that the system asks about, whatever the line says.
    assert!(home.shown(&s).is_empty() && s.store.files().is_empty());
}

#[test]
fn a_key_keeps_its_number_when_its_file_is_written_again() {
    let home = Home::new();
    let other = format!("sk_{}_{}", "live", "2bT8vN5qXz7Kd3WmR9cJ4hLs");
    home.write("shop/.env", &format!("A={}\nB={other}\n", stripe()));
    let mut s = home.scan();
    let ids = |s: &Scan| s.findings.iter().map(|f| f.id).collect::<Vec<_>>();
    let [a, b] = ids(&s)[..] else { panic!() };
    s.run(&home.0);
    assert_eq!(ids(&s), [a, b]);
    std::thread::sleep(Duration::from_millis(20));
    home.write("shop/.env", &format!("PORT=1\nB={other}\nA={}\n", stripe()));
    assert!(s.round(&home.0));
    assert_eq!(ids(&s), [b, a], "each by its key, not by its place");
    // The number still leads to the key, where it is now.
    assert!(s.remove_keys(&[a], &home.0).is_empty());
    assert_eq!(home.read("shop/.env"), format!("PORT=1\nB={other}\n"));
    // Another key in the same place is another finding.
    std::thread::sleep(Duration::from_millis(20));
    home.write("shop/.env", &format!("PORT=1\nB={}\n", stripe()));
    assert_eq!(s.remove_keys(&[b], &home.0).len(), 1);
    assert!(!ids(&s).contains(&b));
}

#[test]
fn a_key_that_stands_in_a_file_more_than_once_is_one_finding() {
    let home = Home::new();
    let key = stripe();
    let text = format!("STRIPE_KEY={key}\nA=1\nPAYMENTS_PASSWORD=\"{key}\"\nB=2\n");
    home.write("shop/.env", &text);
    // One place in this file is an argument, which is not offered to be moved.
    let json = format!(r#"{{"api_key": "{key}", "args": ["--key", "{key}"], "n": 1}}"#);
    home.write("tool/.mcp.json", &json);
    let mut s = home.scan();
    let report = s.report(&home.0);
    let [shop, tool] = &report.findings[..] else {
        panic!("{report:?}")
    };
    assert_eq!((&shop.lines[..], shop.removes), (&[1, 3][..], Some(2)));
    assert_eq!((shop.rule, shop.sure), ("stripe-live-key", true));
    let change = shop.change.as_ref().unwrap();
    assert_eq!(
        (change.name.as_str(), change.edits.len()),
        ("STRIPE_KEY", 2)
    );
    assert_eq!(tool.lines, [1, 1]);
    assert!(tool.change.is_none());
    assert!(s.remove_keys(&[shop.id, tool.id], &home.0).is_empty());
    assert_eq!(home.read("shop/.env"), "A=1\nB=2\n");
    assert_eq!(
        home.read("tool/.mcp.json"),
        r#"{"api_key": "", "args": ["--key", ""], "n": 1}"#
    );
    assert!(s.findings.is_empty());
}

#[test]
fn a_moved_key_leaves_every_place_it_stood_in() {
    let (server, private) = workspace();
    let home = Home::new();
    home.write("shop/.env", &format!("X={0}\nA=1\nY={0}\n", stripe()));
    let mut s = home.scan();
    let id = s.findings[0].id;
    let outcome = s.move_key(&server.signed_in(), id, &target("STRIPE"));
    assert_eq!(outcome.unwrap(), Outcome::Moved);
    assert_eq!(home.read("shop/.env"), "A=1\n");
    assert_eq!(
        open(&private, &server.last(&versions())),
        stripe().as_bytes()
    );
}

#[test]
fn a_block_says_how_its_file_is_now() {
    let home = Home::new();
    let key = format!("STRIPE_KEY={}\n", stripe());
    for file in ["open/.env", "gone/.env", "Documents/.env"] {
        home.write(file, &key);
    }
    home.write("clean/.env", "PORT=1\n");
    home.write("before/.env", &key);
    home.write("other.txt", "x");
    let mut s = started(&home);
    let log = Log::at(&home.0.join("config"));
    let now = |s: &Scan, what: &str, at: u64| {
        let what = home.path(what).into();
        let mut all = s.states(&[Blocked { what, at }], &home.0);
        let state = all.remove(0)?;
        // Each state that is about a key leads to its page.
        let keys = matches!(state.now, Now::Exposed | Now::Moved | Now::Removed);
        assert_eq!(state.pages.len(), usize::from(keys));
        Some(state.now)
    };
    wait();
    // Resolved before an agent tried: the block is not about that key.
    home.write("before/.env", "PORT=1\n");
    s.round(&home.0);
    wait();
    let at = millis(SystemTime::now()).unwrap();
    for file in ["open", "gone", "clean", "before", "Documents", "missing"] {
        log.add("codex", &home.path(&format!("{file}/.env")));
    }
    assert!(s.round(&home.0));
    assert_eq!(now(&s, "gone/.env", at), Some(Now::Exposed));
    wait();
    home.write("gone/.env", "PORT=1\n");
    s.round(&home.0);
    for (what, is) in [
        ("open/.env", Some(Now::Exposed)),
        ("gone/.env", Some(Now::Removed)),
        ("clean/.env", Some(Now::Clean)),
        ("before/.env", Some(Now::Clean)),
        ("Documents/.env", Some(Now::NotScanned)),
        // Never read here, so the window does not learn whether it is there.
        ("missing/.env", Some(Now::NotScanned)),
        ("other.txt", Some(Now::NotScanned)),
    ] {
        assert_eq!(now(&s, what, at), is, "{what}");
    }
    std::fs::remove_file(home.path("clean/.env")).unwrap();
    s.round(&home.0);
    assert_eq!(now(&s, "clean/.env", at), Some(Now::Missing));
    let token = Blocked {
        what: "the GitHub token".into(),
        at,
    };
    assert_eq!(s.states(&[token], &home.0), [None]);
    // Only keys in files are findings.
    assert_eq!(home.shown(&s).len(), 1);
}

#[test]
fn a_finding_from_a_block_stays_when_the_block_is_old() {
    let home = Home::new();
    home.write("shop/vendor/.env", &format!("K={}\n", stripe()));
    let mut s = started(&home);
    let log = Log::at(&home.0.join("config"));
    log.add("codex", &home.path("shop/vendor/.env"));
    s.round(&home.0);
    assert_eq!(home.shown(&s).len(), 1);
    std::fs::write(log.path(), "").unwrap();
    let s = started(&home);
    let found = ("~/shop/vendor/.env".into(), "stripe-live-key", None);
    assert_eq!(home.shown(&s), [found]);
}

#[test]
fn a_folder_the_user_adds_is_scanned_from_then_on() {
    let home = Home::new();
    home.write("Documents/shop/.env", &format!("K={}\n", stripe()));
    let mut s = started(&home);
    assert!(home.shown(&s).is_empty());
    s.add_folder("Documents", true, &home.0).unwrap();
    assert_eq!(home.shown(&s).len(), 1);
    let mut s = started(&home);
    assert_eq!(home.shown(&s).len(), 1);
    assert!(s.report(&home.0).folders[0].added);
    // Taken out again, its findings are not known any more, which is not the same as removed.
    s.add_folder("Documents", false, &home.0).unwrap();
    assert!(home.shown(&s).is_empty() && resolved(&home, &s).is_empty());
    for other in ["..", "shop", "/etc"] {
        assert!(s.add_folder(other, true, &home.0).is_err(), "{other}");
    }
    std::fs::remove_dir_all(home.0.join("Documents")).unwrap();
    let why = s.add_folder("Documents", true, &home.0).unwrap_err();
    assert_eq!(why.message, "This folder is not there.");
    assert!(!s.report(&home.0).folders[0].added);
}

#[test]
fn the_window_hears_of_everything_that_was_refused() {
    let home = Home::new();
    let log = Log::at(&home.0.join("config"));
    log.start().unwrap();
    log.add("codex", "/gone/.env");
    log.add("claude-code", "the GitHub token");
    let mut lines = log.read();
    // Any program of the user can write there.
    lines[1].agent = "<b>".into();
    lines[1].what.push('\n');
    let all = serde_json::to_value(refusals::kept(&lines)).unwrap();
    assert_eq!(all[0]["agent"], "Codex");
    assert_eq!(all[0]["what"], "/gone/.env");
    assert_eq!(all[0]["at"], lines[0].t / 1_000_000);
    assert_eq!(all[1]["agent"], "An agent");
    assert_eq!(all[1]["what"], "the GitHub token");
}
