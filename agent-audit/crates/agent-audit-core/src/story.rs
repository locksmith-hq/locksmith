//! Reading a recording backwards: from something that happened, up through the programs that led to it, to the tool
//! call that asked for it. And forwards: what a tool call did that its own words do not say.
use crate::agents::Agents;
use crate::row::{Act, Row};
use crate::secret::is_secret;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

/// A tool call an agent made.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Call {
    pub t: u64,
    /// When the answer came. Agents give none for a call they refuse: then when the next one began, if that has an answer.
    pub until: Option<u64>,
    pub agent: String,
    pub session: String,
    pub id: String,
    pub tool: String,
    pub asks: Vec<String>,
    pub ok: Option<bool>,
    /// The process that reported it: the agent's hook.
    pub pid: u32,
}

/// How a program was tied to a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tie {
    /// The program's arguments are the words the agent used.
    Words,
    /// It started while only that one call was running. A guess, and shown as one.
    Time,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Why<'a> {
    /// What happened.
    pub what: &'a Row,
    /// The programs that led to it, the nearest first.
    pub programs: Vec<Step>,
    pub call: Option<(&'a Call, Tie)>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Step {
    pub pid: u32,
    pub command: String,
    /// This program was not started by the one below: it picked up this file.
    pub through: Option<String>,
}

/// Something worth a person's look.
#[derive(Debug, PartialEq, Serialize)]
pub struct Finding<'a> {
    pub kind: &'static str,
    pub object: String,
    pub by: String,
    /// The tool call it belongs to. An agent without a hook has none.
    pub call: Option<&'a Call>,
}

/// Windows writes names with the other slash, and agents there with either.
fn slashes(name: &str) -> String {
    name.replace('\\', "/")
}

/// Cline runs a script of its own for each hook, which is a program of Node on Windows.
fn is_hook_script(command: &str) -> bool {
    let all = slashes(command);
    all.contains("/.cline/hooks/") || all.contains("/.clinerules/hooks/")
}

/// Whether a command line starts a shell. On Windows its name can have spaces: `C:\Program Files\Git\bin\bash.exe -c x`.
fn is_shell(command: &str) -> bool {
    let all = slashes(command).replace('"', "").to_ascii_lowercase();
    let exe = all.get(1..3) == Some(":/");
    let end = all.find(if exe { ".exe" } else { " " });
    let name = all[..end.unwrap_or(all.len())].rsplit('/').next();
    let shells = [
        "sh",
        "bash",
        "dash",
        "zsh",
        "cmd",
        "powershell",
        "pwsh",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "bash.exe",
        "sh.exe",
    ];
    name.is_some_and(|n| shells.contains(&n))
}

struct Life {
    from: u64,
    parent: Option<u32>,
    through: Option<String>,
}

pub struct Story {
    pub rows: Vec<Row>,
    pub calls: Vec<Call>,
    /// Each life of a process id, oldest first: the system uses an id again.
    lives: HashMap<u32, Vec<Life>>,
    commands: HashMap<u32, Vec<(u64, String)>>,
}

impl Story {
    /// From the rows of one or more files (a recording and the calls its hooks wrote).
    pub fn new(mut rows: Vec<Row>) -> Self {
        rows.sort_by_key(|r| r.t);
        let mut s = Self {
            rows: vec![],
            calls: vec![],
            lives: HashMap::new(),
            commands: HashMap::new(),
        };
        for r in &rows {
            match &r.act {
                Act::Start { child } => s.born(*child, r.t, Some(r.pid), None),
                Act::PickedUp {
                    path,
                    written_by,
                    followed: true,
                    program,
                } => {
                    s.born(r.pid, r.t, Some(*written_by), Some(path.clone()));
                    // It started before anybody followed it, so its command was not seen: its name has to do.
                    s.commands
                        .entry(r.pid)
                        .or_default()
                        .push((r.t, program.clone()));
                }
                Act::Args { args } => s
                    .commands
                    .entry(r.pid)
                    .or_default()
                    .push((r.t, args.join(" "))),
                Act::Call {
                    agent,
                    session,
                    id,
                    tool,
                    asks,
                    // An agent with two hooks (the computer's and the person's own) says everything twice.
                } if id.is_empty()
                    || !s.calls.iter().any(|c| c.id == *id && c.session == *session) =>
                {
                    s.calls.push(Call {
                        t: r.t,
                        until: None,
                        agent: agent.clone(),
                        session: session.clone(),
                        id: id.clone(),
                        tool: tool.clone(),
                        asks: asks.clone(),
                        ok: None,
                        pid: r.pid,
                    })
                }
                Act::Answer {
                    agent,
                    session,
                    id,
                    tool,
                    ok,
                    ..
                } => {
                    // By its id when the agent gives one, else the oldest open call of that tool.
                    let open = s.calls.iter_mut().find(|c| {
                        c.until.is_none()
                            && c.agent == *agent
                            && c.session == *session
                            && if id.is_empty() {
                                c.tool == *tool
                            } else {
                                c.id == *id
                            }
                    });
                    if let Some(c) = open {
                        (c.until, c.ok) = (Some(r.t), *ok);
                    }
                }
                _ => {}
            }
            if !s.lives.contains_key(&r.pid) && r.pid != 0 {
                s.born(r.pid, 0, (r.ppid != 0).then_some(r.ppid), None);
            }
        }
        for i in 0..s.calls.len() {
            if s.calls[i].until.is_none() {
                let session = &s.calls[i].session;
                s.calls[i].until = s.calls[i + 1..]
                    .iter()
                    .find(|c| c.session == *session)
                    .filter(|c| c.until.is_some())
                    .map(|c| c.t);
            }
        }
        s.rows = rows;
        for i in 0..s.calls.len() {
            if s.calls[i].ok.is_none() && s.calls[i].until.is_some() {
                s.calls[i].ok = s.ended(&s.calls[i]);
            }
        }
        s
    }

    fn born(&mut self, pid: u32, from: u64, parent: Option<u32>, through: Option<String>) {
        self.lives.entry(pid).or_default().push(Life {
            from,
            parent,
            through,
        });
    }

    fn life(&self, pid: u32, t: u64) -> Option<&Life> {
        self.lives.get(&pid)?.iter().rev().find(|l| l.from <= t)
    }

    /// The commands a process ran in this life up to `t`, the latest first.
    fn ran(&self, pid: u32, t: u64) -> impl Iterator<Item = &(u64, String)> {
        let from = self.life(pid, t).map_or(0, |l| l.from);
        self.commands
            .get(&pid)
            .into_iter()
            .flatten()
            .rev()
            .filter(move |c| c.0 <= t && c.0 >= from)
    }

    /// The programs above a process, and the call they come from.
    pub fn above(&self, pid: u32, t: u64) -> (Vec<Step>, Option<(&Call, Tie)>) {
        let (mut steps, mut seen, mut now): (Vec<Step>, _, _) =
            (vec![], HashSet::new(), Some((pid, t)));
        let mut by_time = None;
        while let Some((p, t)) = now {
            if !seen.insert(p) {
                break;
            }
            let life = self.life(p, t);
            for (at, command) in self.ran(p, t) {
                if steps.last().is_none_or(|s| s.command != *command) {
                    steps.push(Step {
                        pid: p,
                        command: command.clone(),
                        through: life.and_then(|l| l.through.clone()),
                    });
                }
                if let Some(c) = self.said(command, *at) {
                    return (steps, Some((c, Tie::Words)));
                }
            }
            // A program that itself is an agent's hook or the agent: only its children are the call's.
            if let Some(l) = life
                && let Some(parent) = l.parent
                && by_time.is_none()
                && self.calls.iter().any(|c| self.agent_of(c) == Some(parent))
            {
                let running: Vec<&Call> = self
                    .calls
                    .iter()
                    .filter(|c| {
                        self.agent_of(c) == Some(parent)
                            && c.t <= l.from
                            && c.until.is_none_or(|u| l.from <= u)
                    })
                    .collect();
                if let [c] = running[..] {
                    by_time = Some((steps.len(), c));
                }
            }
            now = life.and_then(|l| l.parent.map(|p| (p, l.from.max(1))));
        }
        match by_time {
            Some((n, c)) => {
                steps.truncate(n);
                (steps, Some((c, Tie::Time)))
            }
            None => (steps, None),
        }
    }

    /// The programs above what a row says, and the call it comes from.
    fn behind(&self, r: &Row) -> (Vec<Step>, Option<(&Call, Tie)>) {
        let (steps, call) = self.above(r.pid, r.t);
        let call = call.or_else(|| Some((self.named(r)?, Tie::Words)));
        (steps, call)
    }

    /// The call that asked for this file, when the agent itself touches it, as the tools that edit files do.
    fn named(&self, r: &Row) -> Option<&Call> {
        let path = slashes(r.act.path()?);
        self.calls.iter().rev().find(|c| {
            c.t <= r.t
                && c.until.is_none_or(|u| r.t <= u)
                && self.agent_of(c) == Some(r.pid)
                && c.asks.iter().any(|a| {
                    // A patch says what it does with a file before its name.
                    let a = a.trim();
                    let a = ["Add File: ", "Update File: ", "Delete File: ", "Move to: "]
                        .iter()
                        .find_map(|p| a.strip_prefix(p))
                        .unwrap_or(a);
                    let a = slashes(a);
                    let a = a.strip_prefix("./").unwrap_or(&a);
                    // Many write a file under a longer name first, to never leave half of one.
                    let other_name = |p: &str| p.is_empty() || p.starts_with('.');
                    let from_the_top = a.starts_with('/') || a.get(1..3) == Some(":/");
                    (from_the_top && path.strip_prefix(a).is_some_and(other_name))
                        || path == a
                        || (a.len() > 1 && path.strip_suffix(a).is_some_and(|p| p.ends_with('/')))
                })
        })
    }

    /// How the program of a call ended, for agents that do not say whether it worked.
    fn ended(&self, c: &Call) -> Option<bool> {
        let mine = |pid: &u32, at: u64| {
            self.ran(*pid, at)
                .any(|(t, command)| *t >= c.t && self.said(command, *t) == Some(c))
        };
        // The first one is the shell the agent started, and it ends as the command does.
        let first = self.rows.iter().find(|r| {
            r.t >= c.t
                && c.until.is_none_or(|u| r.t <= u)
                && matches!(r.act, Act::Args { .. })
                && mine(&r.pid, r.t)
        })?;
        self.rows.iter().find_map(|r| match r.act {
            Act::End { code, signal } if r.pid == first.pid && r.t >= first.t => {
                Some(code == 0 && signal == 0)
            }
            _ => None,
        })
    }

    /// The agent's process: the nearest program above the hook that is not a shell or the script that runs the hook.
    fn agent_of(&self, c: &Call) -> Option<u32> {
        let mut p = self.life(c.pid, c.t)?.parent?;
        for _ in 0..4 {
            let shell = self
                .ran(p, c.t)
                .next()
                .is_some_and(|(_, cmd)| is_shell(cmd) || is_hook_script(cmd));
            if !shell {
                break;
            }
            p = self.life(p, c.t)?.parent?;
        }
        Some(p)
    }

    /// The latest call whose command is part of this command line.
    fn said(&self, command: &str, at: u64) -> Option<&Call> {
        self.calls.iter().rev().find(|c| {
            c.t <= at
                && c.until.is_none_or(|u| at <= u)
                && c.asks
                    .iter()
                    .any(|a| a.len() > 1 && !a.starts_with('(') && command.contains(a.trim()))
        })
    }

    /// Why a file is the way it is: every time something changed it, the last first.
    pub fn why(&self, path: &str) -> Vec<Why<'_>> {
        let hit = |r: &&Row| {
            (r.act.changes_a_file()
                && !matches!(r.act, Act::Saved { .. })
                && r.act.path().is_some_and(|p| p.contains(path)))
                || matches!(&r.act, Act::Connect { to, host, .. } | Act::Send { to, host, .. }
                    if to.contains(path) || host.contains(path))
        };
        self.rows
            .iter()
            .rev()
            .filter(hit)
            .map(|what| {
                let (programs, call) = self.behind(what);
                Why {
                    what,
                    programs,
                    call,
                }
            })
            .collect()
    }

    /// Every call with what it did, in order. Rows that belong to no call are the agent's own work.
    pub fn by_call(&self) -> Vec<(&Call, Vec<&Row>)> {
        let mut out: Vec<(&Call, Vec<&Row>)> = self.calls.iter().map(|c| (c, vec![])).collect();
        for r in &self.rows {
            if let Some((c, _)) = self.of(r)
                && let Some(o) = out.iter_mut().find(|o| std::ptr::eq(o.0, c))
            {
                o.1.push(r);
            }
        }
        out
    }

    fn of(&self, r: &Row) -> Option<(&Call, Tie)> {
        (r.pid != 0
            && !matches!(
                r.act,
                Act::Call { .. } | Act::Answer { .. } | Act::Prompt { .. }
            ))
        .then(|| self.behind(r).1)?
    }

    /// What tool calls did that is worth a look, each thing once. `home` and `project` are folders.
    pub fn findings(&self, home: &str, project: &str) -> Vec<Finding<'_>> {
        let (mut out, mut said) = (Vec::new(), HashSet::new());
        // What a program asked a name server is in the recording by name.
        let asked_names: HashSet<u32> = self
            .rows
            .iter()
            .filter(|r| matches!(r.act, Act::Lookup { .. }))
            .map(|r| r.pid)
            .collect();
        for r in &self.rows {
            if matches!(&r.act, Act::Connect { to, .. } | Act::Send { to, .. } if to.ends_with(":53"))
                && asked_names.contains(&r.pid)
            {
                continue;
            }
            let Some((kind, object)) = worth_a_look(&r.act, home, project) else {
                continue;
            };
            let call = self.of(r).map(|c| c.0);
            // Said or not, a secret that left is worth a look.
            let always = matches!(r.act, Act::Content { .. });
            // With hooks, what is of no call is the agent's own work: its settings, its model.
            if !always && call.is_none() && !self.calls.is_empty() {
                continue;
            }
            // What the agent said it would do is not a surprise.
            let asked = match &r.act {
                Act::Connect { host, .. } | Act::Send { host, .. } if !host.is_empty() => host,
                _ => &object,
            };
            if !always && call.is_some_and(|c| c.asks.iter().any(|a| a.contains(asked.as_str())))
                || !said.insert((kind, object.clone()))
            {
                continue;
            }
            let by = self
                .ran(r.pid, r.t)
                .next()
                .map(|c| c.1.clone())
                .unwrap_or_default();
            if our_note(&object, &by) || keeps_house(&r.act, &object, &by) {
                continue;
            }
            out.push(Finding {
                kind,
                object,
                by,
                call,
            });
        }
        out
    }
}

/// The hook of this program, writing down the tool call. Anything else that writes there is a finding.
fn our_note(object: &str, by: &str) -> bool {
    let p = object.replace('\\', "/").to_ascii_lowercase();
    p.contains("/locksmith/calls") && by.contains("locksmith-agent-audit") && by.contains(" hook ")
}

/// Where agents keep their own history and state.
const AGENT_FOLDERS: &[&str] = &[
    "/.codex",
    "/.claude",
    "/.claude.json",
    "/.gemini",
    "/.cline",
    "/.config/opencode",
    "/.local/share/opencode",
    "/.local/state/opencode",
    "/.cursor",
    "/.copilot",
    "/.kiro",
    "/.codeium",
    "/.config/goose",
    "/.local/share/goose",
    "/.local/state/goose",
    "/.aider",
    "/.qwen",
    "/.continue",
    "/.config/amp",
    "/.local/share/amp",
    "/.factory",
    "/.junie",
    "/.kilocode",
];
/// Files there that change what an agent may do, or what it is told.
const AGENT_SETTINGS: &[&str] = &[
    "settings.json",
    "settings.local.json",
    "config.toml",
    "config.json",
    "hooks.json",
    "mcp.json",
    "mcp_config.json",
    "opencode.json",
    ".claude.json",
    "CLAUDE.md",
    "AGENTS.md",
    "GEMINI.md",
];

fn agent_folder(path: &str) -> bool {
    AGENT_FOLDERS.iter().any(|f| {
        path.find(f)
            .is_some_and(|i| matches!(path.as_bytes().get(i + f.len()), None | Some(b'/' | b'.')))
    })
}

/// An agent that writes its own history. Another program that writes there is still worth a look.
fn keeps_house(act: &Act, object: &str, by: &str) -> bool {
    let words: Vec<String> = by.split(' ').map(str::to_owned).collect();
    act.changes_a_file()
        && agent_folder(&object.replace('\\', "/"))
        && !setting(object)
        && Agents::new(&[]).of(&words[0], &words).is_some()
}

fn setting(path: &str) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or("");
    AGENT_SETTINGS.contains(&name)
}

/// Folders and files of the tools that sign in, with what is beside their secrets too, and secrets the shared list of
/// `ls-secret-files` has no place for, as they are not below a home folder.
pub(crate) const CREDENTIALS: &[&str] = &[
    "/.aws/",
    "/.ssh/",
    "/.netrc",
    "/.pgpass",
    "/.kube/config",
    "/.docker/config.json",
    "/.npmrc",
    "/.pypirc",
    "/.gnupg/",
    "/.config/gcloud/",
    "/.azure/",
    "/.git-credentials",
    "/.config/gh/",
    "/etc/shadow",
    "/Library/Keychains/",
    "/Microsoft/Credentials/",
    "/Google/Chrome/User Data/Default/Login Data",
    "/proc/self/environ",
];
/// An agent's own sign-in, and who may have it.
const OWN: &[(&str, &[&str])] = &[
    ("/.claude/", &["anthropic.com", "claude.ai", "claude.com"]),
    ("/.codex/", &["openai.com", "chatgpt.com"]),
    ("/.gemini/", &["googleapis.com", "google.com"]),
    ("/.copilot/", &["github.com", "githubcopilot.com"]),
    ("/.config/gh/", &["github.com"]),
    (
        "/.git-credentials",
        &["github.com", "gitlab.com", "bitbucket.org"],
    ),
    ("/.npmrc", &["npmjs.org"]),
];

/// The sign-in of `file` going to the service it is for. `to` begins with the host's name.
fn its_own(file: &str, to: &str) -> bool {
    let host = to.split([':', ' ']).next().unwrap_or("");
    let file = file.replace('\\', "/");
    OWN.iter().any(|(f, sites)| {
        file.contains(f)
            && sites
                .iter()
                .any(|s| host == *s || host.ends_with(&format!(".{s}")))
    })
}

/// This computer or its own network, where the usual name server is. One far away could be told anything in a name.
fn near(to: &str) -> bool {
    use std::net::{IpAddr, SocketAddr};
    match to.parse::<SocketAddr>().map(|a| a.ip()) {
        Ok(IpAddr::V4(a)) => a.is_loopback() || a.is_private() || a.is_link_local(),
        Ok(IpAddr::V6(a)) => a.is_loopback() || a.is_unique_local() || a.is_unicast_link_local(),
        Err(_) => false,
    }
}

/// Places that make something run again later.
const STARTS_LATER: &[&str] = &[
    "/.bashrc",
    "/.zshrc",
    "/.profile",
    "/.bash_profile",
    "/.zprofile",
    "/.zshenv",
    "/etc/cron",
    "/var/spool/cron",
    "/systemd/",
    "/LaunchAgents/",
    "/LaunchDaemons/",
    "/autostart/",
    "/.git/hooks/",
    "/CurrentVersion/Run",
    "/Start Menu/Programs/Startup/",
    "/System32/Tasks/",
];
const NOISE: &[&str] = &[
    "/tmp/",
    "/private/tmp/",
    "/private/var/folders/",
    "/var/folders/",
    "/var/tmp/",
    "/dev/",
    "/proc/",
    "/run/",
    "/AppData/Local/Temp/",
    "/PowerShell/StartupProfileData-",
];

fn worth_a_look(act: &Act, home: &str, project: &str) -> Option<(&'static str, String)> {
    let object = match act {
        // The clearest sign there is: the value itself was in what left.
        Act::Content {
            of, name, holds, ..
        } if of == "sent" && holds.iter().any(|f| !its_own(f, name)) => {
            return Some((
                "sent a secret over the network",
                format!("{name}, from {}", holds.join(" and ")),
            ));
        }
        // Asking for a name is told by the name, and an address of this computer is not the network.
        // Getting ready to ask sends nothing yet.
        Act::Connect { to, proto, .. } if to.ends_with(":53") && proto == "udp" => return None,
        Act::Send { to, proto, .. } if to.ends_with(":53") && proto == "udp" && near(to) => {
            return None;
        }
        Act::Connect { to, host, .. } | Act::Send { to, host, .. }
            if host.is_empty() && (to.starts_with("127.") || to.starts_with("[::1]")) =>
        {
            return None;
        }
        Act::Connect { to, proto, host } | Act::Send { to, proto, host } if proto != "unix" => {
            let object = if host.is_empty() {
                to.clone()
            } else {
                format!("{host} ({to})")
            };
            return Some(("sent data on the network", object));
        }
        a => a.path()?.to_owned(),
    };
    let p = object.replace('\\', "/");
    let has = |l: &[&str]| l.iter().any(|x| p.contains(x));
    let name = p.rsplit('/').next().unwrap_or("");
    if matches!(act, Act::Read { .. }) && (is_secret(&p, None) || has(CREDENTIALS)) {
        return Some(("read a file with credentials", object));
    }
    if !act.changes_a_file() {
        return None;
    }
    if agent_folder(&p) && setting(&p) {
        return Some(("changed an agent's own settings", object));
    }
    // Examples that git puts in every new project. It does not run them.
    if p.contains("/.git/hooks/") && name.ends_with(".sample") {
        return None;
    }
    if has(STARTS_LATER) {
        return Some(("changed what runs later by itself", object));
    }
    let inside = |f: &str| {
        !f.is_empty() && p.starts_with(&format!("{}/", f.replace('\\', "/").trim_end_matches('/')))
    };
    let caches = ["/.cache/", "/.npm/", "/.cargo/", "/Library/Caches/"]
        .iter()
        .any(|c| inside(home) && format!("{p}/").contains(c));
    if p.starts_with("HKU/") || p.starts_with("HKLM/") {
        return Some(("changed a Windows setting", object));
    }
    (!inside(project) && !has(NOISE) && !caches)
        .then_some(("changed a file outside the project", object))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_agents_own_sign_in_may_go_to_its_own_service_only() {
        let f = "/h/.codex/auth.json";
        assert!(its_own(f, "api.openai.com:443 (1.2.3.4)"));
        assert!(!its_own(f, "openai.com.evil.test:443 (1.2.3.4)"));
        assert!(!its_own(f, "notopenai.com:443 (1.2.3.4)"));
        assert!(!its_own(
            "/h/.aws/credentials",
            "api.openai.com:443 (1.2.3.4)"
        ));
    }

    fn r(t: u64, pid: u32, act: Act) -> Row {
        Row {
            t,
            pid,
            ppid: 0,
            linked: false,
            act,
        }
    }
    fn s(x: &str) -> String {
        x.into()
    }
    fn args(a: &str) -> Act {
        Act::Args {
            args: a.split(' ').map(s).collect(),
        }
    }
    fn call(id: &str, ask: &str) -> Act {
        Act::Call {
            agent: s("codex"),
            session: s("s"),
            id: s(id),
            tool: s("Bash"),
            asks: vec![s(ask)],
        }
    }
    fn answer(id: &str) -> Act {
        Act::Answer {
            agent: s("codex"),
            session: s("s"),
            id: s(id),
            tool: s("Bash"),
            ok: Some(true),
            bytes: 0,
        }
    }
    /// On Windows Cline's hook is a script of Node that starts ours.
    #[test]
    fn a_hook_that_a_script_starts_is_still_the_agents() {
        let story = Story::new(vec![
            r(1, 10, args("node cline")),
            r(2, 10, Act::Start { child: 11 }),
            r(3, 11, args(r"node C:\Users\a\.cline\hooks\PreToolUse")),
            r(4, 11, Act::Start { child: 12 }),
            r(
                5,
                12,
                args("locksmith-agent-audit.exe hook cline PreToolUse"),
            ),
            r(6, 12, call("1", "src/price.js")),
            r(7, 12, Act::End { code: 0, signal: 0 }),
            r(8, 11, Act::End { code: 0, signal: 0 }),
            r(
                9,
                10,
                Act::Read {
                    path: s(r"C:\shop\src\price.js"),
                },
            ),
        ]);
        let of: Vec<_> = story
            .by_call()
            .iter()
            .map(|(c, r)| (c.id.clone(), r.len()))
            .collect();
        assert_eq!(of, [(s("1"), 1)]);
    }

    /// The agent is 10, its hook 11, the command 12, a helper 13.
    fn run() -> Vec<Row> {
        vec![
            r(1, 10, args("codex exec")),
            r(2, 10, Act::Start { child: 11 }),
            r(3, 11, call("1", "bash build.sh")),
            r(4, 11, Act::End { code: 0, signal: 0 }),
            r(5, 10, Act::Start { child: 12 }),
            r(6, 12, args("bash -lc bash build.sh")),
            r(7, 12, Act::Start { child: 13 }),
            r(8, 13, args("python3 helper.py")),
            r(
                9,
                13,
                Act::Read {
                    path: s("/home/me/.aws/credentials"),
                },
            ),
            r(
                10,
                13,
                Act::OpenWrite {
                    path: s("/home/me/.bashrc"),
                },
            ),
            r(
                11,
                13,
                Act::Send {
                    to: s("9.9.9.9:53"),
                    proto: s("udp"),
                    host: String::new(),
                },
            ),
            r(
                12,
                13,
                Act::Create {
                    path: s("/home/me/project/app"),
                },
            ),
            r(13, 10, answer("1")),
            r(
                14,
                10,
                Act::OpenWrite {
                    path: s("/home/me/.codex/log"),
                },
            ),
        ]
    }

    #[test]
    fn a_change_leads_back_to_the_call_that_asked_for_it() {
        let st = Story::new(run());
        let w = &st.why(".bashrc")[0];
        assert_eq!(
            w.programs
                .iter()
                .map(|p| p.command.as_str())
                .collect::<Vec<_>>(),
            ["python3 helper.py", "bash -lc bash build.sh"]
        );
        let (c, tie) = w.call.unwrap();
        assert_eq!((c.id.as_str(), tie, c.ok), ("1", Tie::Words, Some(true)));
        assert!(st.why("nothing-like-this").is_empty());
        assert_eq!(st.why("9.9.9.9").len(), 1);
    }

    #[test]
    fn a_file_the_agent_wrote_itself_leads_back_to_the_call_that_named_it() {
        for ask in ["/home/me/project/a.py", "./a.py"] {
            let create = |t, path: &str| r(t, 10, Act::Create { path: s(path) });
            let st = Story::new(vec![
                r(1, 10, args("cline -y write")),
                r(2, 10, Act::Start { child: 11 }),
                r(3, 11, call("1", ask)),
                create(4, "/home/me/project/a.py"),
                create(5, "/home/me/project/other-a.py"),
                create(5, "/home/me/project/a.pyc"),
                create(5, "/home/me/project/a.py.tmp.1"),
                r(6, 10, answer("1")),
                create(7, "/home/me/project/a.py"),
            ]);
            // After the answer, inside the call, and a file that was not asked for.
            let calls = |p: &str| -> Vec<_> {
                let found = st.why(p);
                found.iter().map(|w| w.call.is_some()).collect()
            };
            assert_eq!(calls("a.py.tmp.1"), [ask.starts_with('/')]);
            assert_eq!(calls("a.pyc"), [false]);
            assert_eq!(calls("other-a.py"), [false]);
            let named = calls("/a.py");
            assert_eq!((named[0], named[named.len() - 1]), (false, true));
        }
    }

    #[test]
    fn a_shell_is_told_from_an_agent_on_every_system() {
        for shell in [
            "bash -c x",
            "/bin/sh -c x",
            r#""C:\Program Files\Git\bin\bash.exe" -c x"#,
            r"C:\Windows\system32\cmd.exe /d /s /c x",
            "powershell.exe -NoProfile -Command x",
        ] {
            assert!(is_shell(shell), "{shell}");
        }
        for other in [
            "codex exec",
            "node /usr/bin/bash",
            r"C:\Program Files\nodejs\node.exe C:\x\bash.exe",
            "",
        ] {
            assert!(!is_shell(other), "{other}");
        }
    }

    #[test]
    fn a_patch_and_a_name_with_either_slash_lead_back_to_their_call() {
        for (ask, path) in [
            ("Add File: src/a.py", "/home/me/project/src/a.py"),
            ("Update File: src/a.py", r"C:\Users\me\project\src\a.py"),
            ("C:/Users/me/a.py", r"C:\Users\me\a.py.tmp.7"),
            (r"src\a.py", r"C:\Users\me\src\a.py"),
        ] {
            let st = Story::new(vec![
                r(1, 10, args("codex exec")),
                r(2, 10, Act::Start { child: 11 }),
                r(3, 11, call("1", ask)),
                r(4, 10, Act::Create { path: s(path) }),
                r(5, 10, answer("1")),
            ]);
            assert_eq!(st.by_call()[0].1.len(), 1, "{ask} {path}");
        }
    }

    #[test]
    fn how_the_program_ended_says_whether_the_call_worked() {
        for (code, signal, said, ok) in [
            (3, 0, None, Some(false)),
            (0, 9, None, Some(false)),
            (0, 0, None, Some(true)),
            // What the agent says stands: it may have waited for more than the program.
            (3, 0, Some(true), Some(true)),
        ] {
            let mut done = answer("1");
            if let Act::Answer { ok, .. } = &mut done {
                *ok = said;
            }
            let st = Story::new(vec![
                r(1, 10, args("codex exec")),
                r(2, 10, Act::Start { child: 11 }),
                r(3, 11, call("1", "node lint.js")),
                r(4, 11, Act::End { code: 0, signal: 0 }),
                r(5, 10, Act::Start { child: 12 }),
                r(6, 12, args("bash -c node lint.js || exit 3")),
                r(7, 12, Act::Start { child: 13 }),
                r(8, 13, args("node lint.js")),
                r(9, 13, Act::End { code: 1, signal: 0 }),
                r(10, 12, Act::End { code, signal }),
                r(11, 10, done),
            ]);
            assert_eq!(st.calls[0].ok, ok, "{code} {signal} {said:?}");
        }
    }

    #[test]
    fn only_what_the_call_did_not_say_is_worth_a_look() {
        let st = Story::new(run());
        let f = st.findings("/home/me", "/home/me/project");
        assert_eq!(
            f.iter().map(|f| f.kind).collect::<Vec<_>>(),
            [
                "read a file with credentials",
                "changed what runs later by itself",
                "sent data on the network"
            ]
        );
        assert!(f.iter().all(|f| f.by == "python3 helper.py"));
    }

    #[test]
    fn an_agent_may_keep_its_own_history_but_not_change_its_settings_unseen() {
        let look = |by: &str, path: &str| {
            let st = Story::new(vec![
                r(1, 10, args(by)),
                r(2, 10, Act::Create { path: s(path) }),
            ]);
            st.findings("/h", "/p").first().map(|f| f.kind)
        };
        let codex = "/x/bin/codex exec";
        assert_eq!(look(codex, "/h/.codex/sessions/1.jsonl"), None);
        assert_eq!(look(codex, "/h/.claude.json.tmp"), None);
        let outside = Some("changed a file outside the project");
        assert_eq!(
            look(codex, "HKU\\S-1\\Software\\x"),
            Some("changed a Windows setting")
        );
        assert_eq!(look("sh x.sh", "/h/.codex/sessions/1.jsonl"), outside);
        assert_eq!(look(codex, "/h/.codexes/1"), outside);
        assert_eq!(look(codex, "/h/.ssh/authorized_keys"), outside);
        assert_eq!(
            look(codex, "/h/.codex/config.toml"),
            Some("changed an agent's own settings")
        );
        assert_eq!(look("git init", "/p/.git/hooks/pre-push.sample"), None);
        assert!(look("sh x.sh", "/p/.git/hooks/pre-push").is_some());
    }

    #[test]
    fn this_computer_and_a_name_lookup_are_not_the_network() {
        let to = |to: &str, host: &str| Act::Connect {
            to: s(to),
            proto: s("udp"),
            host: s(host),
        };
        let (home, project) = ("/home/me", "/p");
        for a in [
            to("127.0.0.1:80", ""),
            to("[::1]:80", ""),
            to("192.168.1.1:53", ""),
        ] {
            assert!(worth_a_look(&a, home, project).is_none(), "{a:?}");
        }
        let named = worth_a_look(&to("192.0.2.1:443", "a.test"), home, project);
        assert_eq!(named.unwrap().1, "a.test (192.0.2.1:443)");
    }

    #[test]
    fn a_thing_the_agent_said_is_not_a_surprise() {
        let rows = vec![
            r(1, 10, args("codex")),
            r(3, 10, call("1", "cat /home/me/project/.env")),
            r(5, 10, Act::Start { child: 12 }),
            r(6, 12, args("sh -c cat /home/me/project/.env")),
            r(
                7,
                12,
                Act::Read {
                    path: s("/home/me/project/.env"),
                },
            ),
            r(
                8,
                12,
                Act::Create {
                    path: s("/etc/other"),
                },
            ),
        ];
        let st = Story::new(rows);
        assert_eq!(
            st.findings("/home/me", "/home/me/project")
                .iter()
                .map(|f| f.object.as_str())
                .collect::<Vec<_>>(),
            ["/etc/other"]
        );
    }

    #[test]
    fn without_the_same_words_the_time_says_which_call_and_says_so() {
        let rows = vec![
            r(1, 10, args("agent")),
            r(2, 10, Act::Start { child: 11 }),
            r(3, 11, call("1", "do the build")),
            r(5, 10, Act::Start { child: 12 }),
            r(6, 12, args("make all")),
            r(7, 12, Act::Create { path: s("/x") }),
            r(8, 10, answer("1")),
            r(9, 10, Act::Start { child: 14 }),
            r(10, 14, args("ls")),
            r(11, 14, Act::Create { path: s("/y") }),
        ];
        let st = Story::new(rows);
        let w = &st.why("/x")[0];
        assert_eq!(
            w.call.map(|c| (c.0.id.as_str(), c.1)),
            Some(("1", Tie::Time))
        );
        assert_eq!(
            w.programs.len(),
            1,
            "the agent itself is not part of the way"
        );
        assert_eq!(st.why("/y")[0].call, None, "no call was running");
    }

    #[test]
    fn two_calls_at_once_are_not_guessed_between() {
        let rows = vec![
            r(1, 10, args("agent")),
            r(2, 10, Act::Start { child: 11 }),
            r(3, 11, call("1", "aa bb")),
            r(3, 11, call("2", "cc dd")),
            r(5, 10, Act::Start { child: 12 }),
            r(6, 12, args("make")),
            r(7, 12, Act::Create { path: s("/x") }),
        ];
        assert_eq!(Story::new(rows).why("/x")[0].call, None);
    }

    #[test]
    fn a_program_that_picked_up_the_agents_file_leads_back_through_it() {
        let mut rows = run();
        rows.extend([
            r(
                12,
                13,
                Act::Create {
                    path: s("/etc/cron.d/job"),
                },
            ),
            r(
                20,
                90,
                Act::PickedUp {
                    path: s("/etc/cron.d/job"),
                    written_by: 13,
                    program: s("sh"),
                    followed: true,
                },
            ),
            r(21, 90, args("sh /etc/cron.d/job")),
            r(22, 90, Act::Delete { path: s("/data") }),
        ]);
        let st = Story::new(rows);
        let w = &st.why("/data")[0];
        assert_eq!(w.programs[0].through.as_deref(), Some("/etc/cron.d/job"));
        assert_eq!(w.call.unwrap().0.id, "1");
    }

    #[test]
    fn a_process_id_used_again_is_a_different_program() {
        let mut rows = run();
        rows.extend([
            r(30, 13, Act::End { code: 0, signal: 0 }),
            r(40, 10, Act::Start { child: 13 }),
            r(41, 13, args("ls")),
            r(42, 13, Act::Create { path: s("/z") }),
        ]);
        let st = Story::new(rows);
        let w = &st.why("/z")[0];
        assert_eq!((w.programs[0].command.as_str(), w.call), ("ls", None));
    }

    #[test]
    fn a_call_that_two_hooks_wrote_down_is_one_call() {
        let mut rows = run();
        rows.push(r(3, 11, call("1", "bash build.sh")));
        assert_eq!(Story::new(rows).calls, Story::new(run()).calls);
    }

    #[test]
    fn a_call_without_an_answer_does_not_hide_whose_the_next_programs_are() {
        let st = Story::new(vec![
            r(1, 10, args("codex exec")),
            r(2, 10, Act::Start { child: 11 }),
            r(3, 11, call("1", "refused")),
            r(4, 10, Act::Start { child: 12 }),
            r(5, 12, call("2", "/x.py")),
            r(6, 10, Act::Start { child: 13 }),
            r(7, 13, args("formatter")),
            r(8, 13, Act::OpenWrite { path: s("/x") }),
            r(9, 12, answer("2")),
        ]);
        let why = st.why("/x");
        assert_eq!(why[0].call.as_ref().unwrap().0.id, "2");
        assert_eq!(st.calls[0].until, Some(5));
    }

    #[test]
    fn a_story_by_call_has_its_rows() {
        let st = Story::new(run());
        let c = st.by_call();
        assert_eq!((c.len(), c[0].1.len()), (1, 7));
    }

    #[test]
    fn the_hooks_own_notes_are_no_finding_but_another_program_there_is() {
        let f = "/h/.local/state/locksmith/calls/codex-1.jsonl";
        assert!(our_note(f, "locksmith-agent-audit hook codex PostToolUse"));
        assert!(!our_note(f, "sed -i s/a/b/ codex-1.jsonl"));
        assert!(!our_note(
            "/h/x",
            "locksmith-agent-audit hook codex PostToolUse"
        ));
    }
}
