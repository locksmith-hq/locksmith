//! Secrets are taken out here, on the computer, before a row is written anywhere.
use crate::row::Act;
use ls_redact::shapes::Redactor;
use regex::{Captures, Regex};
use std::borrow::Cow;
use zeroize::Zeroize;

pub(crate) const GONE: &str = "[REDACTED]";

pub(crate) fn wipe(s: Cow<'_, str>) {
    if let Cow::Owned(mut s) = s {
        s.zeroize();
    }
}

pub struct Cleaner {
    shapes: Redactor,
    /// `--token abc` inside a longer command line.
    flag: Regex,
    /// `curl -u name:password`.
    login: Regex,
    /// Agent Audit's own: a computer's token, and the key that machines join with.
    ours: Regex,
}

impl Default for Cleaner {
    fn default() -> Self {
        Self::new()
    }
}

impl Cleaner {
    pub fn new() -> Self {
        Self {
            shapes: Redactor::new(),
            flag: Regex::new(r#"(--?[A-Za-z][\w-]*)(\s+)('[^']*'|"[^"]*"|[^\s\-'"]\S*)"#)
                .expect("flag pattern"),
            login: Regex::new(r#"(^|\s)(-u|--user|--proxy-user)(\s+|=|)(['"]?[^\s:'"]+:)[^\s'"]+"#)
                .expect("login pattern"),
            ours: Regex::new(r"\bls(?:rec|enr)_[\w-]{20,}").expect("own pattern"),
        }
    }

    fn secret_flag(&self, arg: &str) -> bool {
        arg.starts_with('-')
            && !arg.contains(['=', ' '])
            && self.shapes.is_denied_name(arg.trim_start_matches('-'))
    }

    /// Free text: a command, a path, a web address.
    pub fn text(&self, s: &str) -> String {
        // All three flags have this in them, and few texts do.
        let login = if s.contains("-u") {
            self.login.replace_all(s, |c: &Captures<'_>| {
                format!("{}{}{}{}{GONE}", &c[1], &c[2], &c[3], &c[4])
            })
        } else {
            Cow::Borrowed(s)
        };
        let flag = self.flag.replace_all(&login, |c: &Captures<'_>| {
            if self.secret_flag(&c[1]) {
                format!("{}{}{GONE}", &c[1], &c[2])
            } else {
                c[0].to_owned()
            }
        });
        let ours = self.ours.replace_all(&flag, GONE);
        let clean = self.shapes.scrub(&ours).into_owned();
        // What a later step took out is still in the text of an earlier one.
        wipe(ours);
        wipe(flag);
        wipe(login);
        clean
    }

    /// The arguments of a program. A flag's value goes when the flag's name says it is a secret.
    pub fn args(&self, args: &[String]) -> Vec<String> {
        let mut out: Vec<String> = Vec::with_capacity(args.len());
        for (i, a) in args.iter().enumerate() {
            let before = i.checked_sub(1).map(|i| args[i].as_str());
            if before.is_some_and(|b| self.secret_flag(b)) && !a.starts_with("--") {
                out.push(GONE.into());
            } else if let (Some("-u" | "--user" | "--proxy-user"), Some((user, _))) =
                (before, a.split_once(':'))
            {
                out.push(format!("{user}:{GONE}"));
            } else if let Some((k, _)) = a.split_once('=')
                && !k.contains(char::is_whitespace)
                && self.shapes.is_denied_name(k.trim_start_matches('-'))
            {
                out.push(format!("{k}={GONE}"));
            } else {
                out.push(self.text(a));
            }
        }
        out
    }

    /// Every text of a row.
    pub fn act(&self, mut act: Act) -> Act {
        if let Act::Args { args } = &mut act {
            *args = self.args(args);
        }
        if let Act::ManyFiles { names, .. } = &mut act
            && !names.is_empty()
        {
            *names = crate::listed::cleaned(names, |s| self.text(s));
        }
        each_text(&mut act, &mut |s| {
            let clean = self.text(s);
            if clean != *s {
                *s = clean;
            }
        });
        act
    }
}

/// Every text of a row that something outside chose.
pub(crate) fn each_text(act: &mut Act, fix: &mut dyn FnMut(&mut String)) {
    match act {
        Act::Args { args } => args.iter_mut().for_each(fix),
        Act::Rename { from, path } => {
            fix(from);
            fix(path);
        }
        Act::Program { path }
        | Act::Read { path }
        | Act::Create { path }
        | Act::OpenWrite { path }
        | Act::Saved { path, .. }
        | Act::Delete { path }
        | Act::Mkdir { path }
        | Act::Rmdir { path }
        | Act::Link { path }
        | Act::Symlink { path }
        | Act::Mknod { path }
        | Act::Ours { path }
        | Act::ManyFiles { path, .. }
        | Act::Change { path, .. } => fix(path),
        Act::PickedUp { path, program, .. } => {
            fix(path);
            fix(program);
        }
        Act::SecretRead {
            path,
            program,
            by,
            session,
            ..
        } => {
            fix(path);
            fix(program);
            fix(by);
            fix(session);
        }
        Act::LeftSecrets {
            path,
            program,
            secrets,
        } => {
            fix(path);
            fix(program);
            for s in secrets {
                fix(&mut s.name);
                fix(&mut s.from);
            }
        }
        Act::Connect { to, host, .. } | Act::Send { to, host, .. } => {
            fix(to);
            fix(host);
        }
        Act::MaySend {
            to,
            host,
            holds,
            secrets,
        } => {
            fix(to);
            fix(host);
            holds.iter_mut().for_each(&mut *fix);
            for s in secrets {
                fix(&mut s.name);
                fix(&mut s.from);
            }
        }
        Act::Listen { to, .. } | Act::Bind { to, .. } => fix(to),
        Act::Lookup { name } => fix(name),
        Act::Content {
            name,
            text,
            holds,
            secrets,
            ..
        } => {
            fix(name);
            holds.iter_mut().for_each(&mut *fix);
            for s in secrets {
                fix(&mut s.name);
                fix(&mut s.from);
            }
            fix(text);
        }
        Act::Call {
            agent,
            session,
            id,
            asks,
            tool,
            sub,
            ..
        } => {
            fix(&mut sub.id);
            fix(&mut sub.kind);
            fix(&mut sub.starts);
            fix(agent);
            fix(session);
            fix(id);
            asks.iter_mut().for_each(&mut *fix);
            fix(tool);
        }
        Act::Answer {
            agent,
            session,
            id,
            tool,
            ..
        } => {
            fix(agent);
            fix(session);
            fix(id);
            fix(tool);
        }
        Act::Prompt {
            agent,
            session,
            text,
            ..
        }
        | Act::Reply {
            agent,
            session,
            text,
        } => {
            fix(agent);
            fix(session);
            fix(text);
        }
        Act::Turn { agent, session, .. } | Act::Session { agent, session } => {
            fix(agent);
            fix(session);
        }
        Act::Title {
            agent,
            session,
            title,
        } => {
            fix(agent);
            fix(session);
            fix(title);
        }
        Act::Recording { folder, .. } => fix(folder),
        Act::ForCall { id } => fix(id),
        Act::Start { .. }
        | Act::End { .. }
        | Act::Signal { .. }
        | Act::Gap { .. }
        | Act::Summary { .. } => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Built at run time, so no scanner takes the test for a leak.
    fn token() -> String {
        format!("{}_{}", "ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")
    }

    #[test]
    fn our_own_key_and_token_go_wherever_they_are() {
        for kind in ["rec", "enr"] {
            let key = format!("ls{kind}_{}", "A1b2C3d4E5f6-G7h8_".repeat(5));
            for text in [format!("run {key} now"), format!("KEY='{key}'"), key] {
                let clean = Cleaner::new().text(&text);
                assert!(!clean.contains("A1b2") && clean.contains(GONE), "{clean}");
            }
        }
        assert_eq!(
            Cleaner::new().text("starts with lsenr_"),
            "starts with lsenr_"
        );
    }

    #[test]
    fn a_secret_in_any_place_of_a_command_goes() {
        let (c, t) = (Cleaner::new(), token());
        for args in [
            vec![
                "curl".into(),
                "-H".into(),
                format!("Authorization: Bearer {t}"),
            ],
            vec!["deploy".into(), "--token".into(), "hunter2hunter2".into()],
            vec!["deploy".into(), "--api-key=hunter2hunter2".into()],
            vec![
                "sh".into(),
                "-c".into(),
                "deploy --password hunter2hunter2 now".into(),
            ],
            vec![
                "sh".into(),
                "-c".into(),
                "DB_PASSWORD=hunter2hunter2 ./run".into(),
            ],
            vec!["curl".into(), "-u".into(), "bob:hunter2hunter2".into()], // gitleaks:allow (made up)
            vec![
                "sh".into(),
                "-c".into(),
                "curl -u bob:hunter2hunter2 https://x.test".into(), // gitleaks:allow (made up)
            ],
            vec!["curl".into(), "-ubob:hunter2hunter2".into()], // gitleaks:allow (made up)
            vec![
                "sh".into(),
                "-c".into(),
                "curl -ubob:hunter2hunter2 x".into(),
            ],
            vec![
                "deploy".into(),
                "--password".into(),
                "-hunter2hunter2".into(),
            ],
            vec![
                "git".into(),
                "clone".into(),
                format!("https://bob:{t}@github.com/a/b"),
            ],
        ] {
            let out = c.args(&args).join(" ");
            assert!(
                !out.contains("hunter2") && !out.contains(&t),
                "left in: {out}"
            );
            assert!(out.contains(GONE), "{out}");
        }
    }

    #[test]
    fn an_ordinary_command_is_left_as_it_was() {
        let c = Cleaner::new();
        let args: Vec<String> = [
            "cargo",
            "test",
            "-p",
            "api",
            "--",
            "--nocapture",
            "src/token.rs",
        ]
        .map(String::from)
        .into();
        assert_eq!(c.args(&args), args);
        assert_eq!(
            c.text("/home/me/project/src/main.rs"),
            "/home/me/project/src/main.rs"
        );
        // The ids of agents: a call and its answer find each other by them.
        for id in [
            "040770b2-7435-464a-9d09-2a4f4796c1ee",
            "toolu_01NB8BSbvWKKc1Gn9fGsQBCW",
            "call_9aQ2",
        ] {
            assert_eq!(c.text(id), id);
        }
    }

    #[test]
    fn every_kind_of_row_is_cleaned() {
        let (c, t) = (Cleaner::new(), token());
        let s = || t.clone();
        let p = String::from("tcp");
        for act in [
            Act::Program { path: s() },
            Act::Args { args: vec![s()] },
            Act::Read { path: s() },
            Act::SecretRead {
                path: s(),
                program: s(),
                refused: false,
                by: s(),
                session: String::new(),
                temporary: false,
            },
            Act::LeftSecrets {
                path: s(),
                program: s(),
                secrets: vec![crate::row::Left {
                    name: s(),
                    kind: String::new(),
                    from: s(),
                    line: 0,
                }],
            },
            Act::Create { path: s() },
            Act::OpenWrite { path: s() },
            Act::Saved {
                path: s(),
                size: None,
            },
            Act::Delete { path: s() },
            Act::Rename {
                from: s(),
                path: s(),
            },
            Act::Mkdir { path: s() },
            Act::Rmdir { path: s() },
            Act::Link { path: s() },
            Act::Symlink { path: s() },
            Act::Mknod { path: s() },
            Act::ManyFiles {
                path: s(),
                files: 1,
                deleted: 0,
                other: 0,
                read: 0,
                names: String::new(),
            },
            Act::Change {
                path: s(),
                what: vec![],
            },
            Act::Connect {
                to: s(),
                proto: p.clone(),
                host: s(),
            },
            Act::Send {
                to: s(),
                proto: p.clone(),
                host: s(),
            },
            Act::Listen {
                to: s(),
                proto: p.clone(),
            },
            Act::Bind { to: s(), proto: p },
            Act::Lookup { name: s() },
            Act::PickedUp {
                path: s(),
                written_by: 1,
                program: s(),
                followed: false,
            },
            Act::Call {
                agent: s(),
                session: s(),
                id: s(),
                tool: s(),
                asks: vec![s()],
                source: crate::Source::Hook,
                sub: Default::default(),
            },
            Act::Answer {
                agent: s(),
                session: s(),
                id: s(),
                tool: s(),
                ok: None,
                bytes: 0,
                source: crate::Source::Hook,
            },
        ] {
            let out = serde_json::to_string(&c.act(act)).unwrap();
            assert!(!out.contains(&t), "left in: {out}");
        }
    }
}
