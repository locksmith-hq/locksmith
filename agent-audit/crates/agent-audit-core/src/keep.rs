//! What a recording keeps of what an agent did. Every row goes one of three ways, and [`lane`] is the only place that says
//! which:
//!
//! - [`Lane::Always`]: what tells the story, and all that has to do with secrets, and changes to
//!   what runs later by itself or what an agent may do. Never cut, however much there is.
//! - [`Lane::Named`]: other files, by name and with the beginning of their text. A program's first [`NAMED`] in a minute
//!   in the project, and as many elsewhere.
//! - [`Lane::Counted`]: the files after those, and the system's own that are read. Only numbers, one row for a folder.
//!
//! So it does not matter what an install, a build or a tool nobody heard of is called: only how much it does.
use crate::Act;
use crate::content::{holds_secrets, routine};
use crate::names::packages;
use crate::story::steers;
use std::path::Path;

/// How many files that a program changes in a minute are told by name, and as many that it reads.
pub const NAMED: usize = 100;

/// Whether this is a file of the project that the agent works in, and not of a package that is installed there.
/// [`NAMED`] is for these alone, and once more for all others.
pub fn is_of_project(path: &str, project: &Path) -> bool {
    let project = project.to_str().unwrap_or_default();
    let project = project.trim_end_matches(['/', '\\']);
    let rest = path.strip_prefix(project);
    !project.is_empty()
        && rest.is_some_and(|r| r.starts_with(['/', '\\']))
        && packages(path).is_none()
}

/// What a row is about. A new kind of row has to be put in one of these, or this does not compile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Of {
    /// Not one file among many: a program, a command, a site, a secret, a tool call, or the recording itself.
    Event,
    Read,
    /// A file that is made or opened for writing.
    Made,
    Deleted,
    /// Saved, renamed, a new folder or new permissions.
    Changed,
}

pub fn of(act: &Act) -> Of {
    match act {
        Act::Recording { .. }
        | Act::Start { .. }
        | Act::Program { .. }
        | Act::Args { .. }
        | Act::ForCall { .. }
        | Act::End { .. }
        | Act::SecretRead { .. }
        | Act::LeftSecrets { .. }
        | Act::Connect { .. }
        | Act::Send { .. }
        | Act::MaySend { .. }
        | Act::Content { .. }
        | Act::Listen { .. }
        | Act::Bind { .. }
        | Act::Lookup { .. }
        | Act::Signal { .. }
        | Act::ManyFiles { .. }
        | Act::PickedUp { .. }
        | Act::Ours { .. }
        | Act::Session { .. }
        | Act::Title { .. }
        | Act::Call { .. }
        | Act::Answer { .. }
        | Act::Prompt { .. }
        | Act::Reply { .. }
        | Act::Turn { .. }
        | Act::Gap { .. }
        | Act::Summary { .. } => Of::Event,
        Act::Read { .. } => Of::Read,
        Act::Create { .. }
        | Act::OpenWrite { .. }
        | Act::Link { .. }
        | Act::Symlink { .. }
        | Act::Mknod { .. } => Of::Made,
        Act::Delete { .. } | Act::Rmdir { .. } => Of::Deleted,
        Act::Saved { .. } | Act::Rename { .. } | Act::Mkdir { .. } | Act::Change { .. } => {
            Of::Changed
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    Always,
    Named,
    Counted,
}

/// What the recorder knows of the file of a row.
#[derive(Clone, Copy, Debug, Default)]
pub struct Known {
    /// Secrets were found in it or were copied to it, under this name or the one it had.
    pub secret: bool,
    /// This program did something with it in this minute that was told by name.
    pub named: bool,
    /// Of how many files that was told in this minute.
    pub told: usize,
}

pub fn lane(act: &Act, known: Known) -> Lane {
    let of = of(act);
    let (Some(path), false) = (act.path(), of == Of::Event) else {
        return Lane::Always;
    };
    // A name that says what is in it is told, and so is what became of such a file.
    let from = matches!(act, Act::Rename { from, .. } if holds_secrets(from));
    if known.secret || from || holds_secrets(path) {
        return Lane::Always;
    }
    // Nobody can hide such a change behind a thousand others.
    if of != Of::Read && steers(path).is_some() {
        return Lane::Always;
    }
    if of == Of::Read && routine(path) {
        return Lane::Counted;
    }
    if known.named || known.told < NAMED {
        return Lane::Named;
    }
    Lane::Counted
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const FEW: Known = Known {
        secret: false,
        named: false,
        told: 0,
    };
    const MANY: Known = Known { told: NAMED, ..FEW };

    fn act(kind: &str, path: &str) -> Act {
        // Every field that any of them has.
        let all = json!({
            "do": kind, "path": path, "from": "/p/x", "size": 1, "what": ["mode"], "agent": "a", "platform": "p",
            "version": "1", "child": 1, "args": [], "id": "1", "code": 0, "secrets": [], "to": "a.test:443",
            "proto": "tcp", "of": "sent", "name": "a.test", "bytes": 1, "target": 1, "signal": 1, "written_by": 1,
            "program": "p", "followed": true, "session": "s", "title": "t", "tool": "t", "asks": [], "ok": true,
            "chars": 1, "text": "t", "open": true, "lost": 1, "rows": 1, "still_running": 0
        });
        serde_json::from_value(all).unwrap_or_else(|e| panic!("{kind}: {e}"))
    }

    const EVENTS: [&str; 27] = [
        "recording",
        "start",
        "program",
        "args",
        "for_call",
        "end",
        "secret_read",
        "left_secrets",
        "connect",
        "send",
        "content",
        "listen",
        "bind",
        "lookup",
        "signal",
        "many_files",
        "picked_up",
        "ours",
        "session",
        "title",
        "call",
        "answer",
        "prompt",
        "reply",
        "turn",
        "gap",
        "summary",
    ];
    const CHANGES: [&str; 11] = [
        "create",
        "open_write",
        "link",
        "symlink",
        "mknod",
        "delete",
        "rmdir",
        "saved",
        "rename",
        "mkdir",
        "change",
    ];

    #[test]
    fn what_tells_the_story_is_always_kept() {
        for kind in EVENTS {
            let act = act(kind, "/p/a");
            assert_eq!(lane(&act, MANY), Lane::Always, "{kind}");
            assert!(!act.changes_a_file(), "{kind}");
        }
    }

    #[test]
    fn a_file_is_told_by_name_until_there_are_very_many() {
        for kind in CHANGES.iter().chain(&["read"]) {
            let of = act(kind, "/p/src/a.rs");
            assert_eq!(of.changes_a_file(), *kind != "read", "{kind}");
            let last = Known {
                told: NAMED - 1,
                ..FEW
            };
            assert_eq!(lane(&of, last), Lane::Named, "{kind}");
            assert_eq!(lane(&of, MANY), Lane::Counted, "{kind}");
            // One that was told goes on by name.
            let named = Known {
                named: true,
                ..MANY
            };
            assert_eq!(lane(&of, named), Lane::Named, "{kind}");
        }
    }

    #[test]
    fn nothing_that_has_to_do_with_a_secret_is_only_counted() {
        for kind in CHANGES.iter().chain(&["read"]) {
            for path in ["/p/.env", "/h/.ssh/id_ed25519", "/h/.aws/credentials"] {
                assert_eq!(lane(&act(kind, path), MANY), Lane::Always, "{kind} {path}");
            }
            // The name says nothing, and secrets were found in it, even in a folder of the system.
            let secret = Known {
                secret: true,
                ..MANY
            };
            for path in ["/tmp/a", "/p/notes.txt", "/usr/lib/a.so"] {
                assert_eq!(
                    lane(&act(kind, path), secret),
                    Lane::Always,
                    "{kind} {path}"
                );
            }
        }
        let moved = Act::Rename {
            from: "/p/.env".into(),
            path: "/p/b".into(),
        };
        assert_eq!(lane(&moved, MANY), Lane::Always);
    }

    #[test]
    fn a_change_to_what_runs_later_is_not_hidden_by_many_others() {
        for path in [
            "/h/.zshrc",
            "/h/Library/LaunchAgents/a.plist",
            "/p/.git/hooks/pre-commit",
            "/p/.claude/settings.json",
        ] {
            for kind in CHANGES {
                assert_eq!(lane(&act(kind, path), MANY), Lane::Always, "{kind} {path}");
            }
            assert_eq!(lane(&act("read", path), MANY), Lane::Counted, "{path}");
        }
        let example = act("create", "/p/.git/hooks/pre-commit.sample");
        assert_eq!(lane(&example, MANY), Lane::Counted);
    }

    #[test]
    fn a_project_has_its_own_files_and_not_its_packages() {
        let of = |path, project| is_of_project(path, Path::new(project));
        assert!(of("/h/p/src/a.rs", "/h/p") && of("/h/p/a", "/h/p/"));
        assert!(!of("/h/p/node_modules/a/b.js", "/h/p"));
        assert!(!of("/h/pp/a", "/h/p") && !of("/h/.agent/a", "/h/p"));
        assert!(!of("/h/p/a", ""));
    }

    #[test]
    fn what_the_system_reads_for_itself_is_counted_from_the_first() {
        let lib = "/usr/lib/libc.so.6";
        assert_eq!(lane(&act("read", lib), FEW), Lane::Counted);
        // To change it is another thing.
        assert_eq!(lane(&act("saved", lib), FEW), Lane::Named);
    }
}
