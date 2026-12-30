//! Which reads of a file are worth telling the owners about: an agent, or a program it started, opened a file with
//! secrets in it. The recording has every read; this picks these out, so nobody has to know the names of such files twice.
use crate::agents::KNOWN;
use crate::content::{holds_secrets, routine, telling};
use crate::row::Act;
use ls_secret_files::{At, Kind, Sure};
use std::collections::HashMap;

/// Whether this file has secrets in it. `found` is whether some were in the text that was looked at, and `None` when the
/// text could not be seen: then the name has to do.
pub fn is_secret(path: &str, found: Option<bool>) -> bool {
    let p = path.replace('\\', "/");
    let low = p.to_ascii_lowercase();
    let name = low.rsplit('/').next().unwrap_or("");
    if low.starts_with("/proc/") {
        return low.ends_with("/environ") && !low.starts_with("/proc/self/");
    }
    // The system encrypts these, and every program that opens a secure connection looks at them.
    if low.contains("/keychains/") {
        return false;
    }
    if telling(&p) {
        // `tokenizer.json` of a language model.
        return !name.starts_with("tokeni");
    }
    if routine(&p) {
        return false;
    }
    // Locked, so there is nothing to find in its text.
    if name == "login data" {
        return true;
    }
    match ls_secret_files::find(&p) {
        // Made for secrets, whatever its text looks like. A `.env` often has only settings.
        Some(f) if f.sure == Sure::Yes && f.kind != Kind::Env => true,
        // Most files with this ending are certificates, which are public.
        Some(_) => found.unwrap_or(!name.ends_with(".pem") || name.contains("key")),
        // The shared list knows these two folders whole: the rest is public, or only about where to connect.
        None if low.contains("/.ssh/") || low.contains("/.gnupg/") => false,
        None if ELSEWHERE.iter().any(|x| low.contains(x)) => found.unwrap_or(true),
        // Beside a secret of a tool. Its name says nothing, its text may.
        None => found == Some(true) && holds_secrets(&p),
    }
}

/// Secrets that are not below a home folder, or only on one system.
const ELSEWHERE: &[&str] = &["/etc/shadow", "/microsoft/credentials/"];

/// Whether a tool is made to sign in with this file: `git push` opens a key as its work. That a key was used there is what
/// the command says already, and telling the owners of each one would hide what matters. A file beside the one it signs
/// in with is its own too.
fn is_for(tool: &str, path: &str) -> bool {
    let p = path.replace('\\', "/");
    if let Some(f) = ls_secret_files::find(&p) {
        return f.is_for(tool);
    }
    let low = p.to_ascii_lowercase();
    ls_secret_files::PLACES.iter().any(|place| {
        let (At::File(at) | At::Folder(at)) = place.at;
        place.tools.contains(&tool)
            && at
                .rsplit_once('/')
                .is_some_and(|(folder, _)| low.contains(&format!("/{folder}/")))
    })
}

/// Whether this is what the agent itself signs in with. Only the agent's own process may say so, not what it starts.
pub fn agent_signs_in_with(agent: &str, path: &str) -> bool {
    KNOWN
        .iter()
        .any(|(program, name)| *name == agent && is_for(program, path))
}

/// An agent's own sign-in, and who may have it.
const OWN: &[(&str, &[&str])] = &[
    ("/.claude/", &["anthropic.com", "claude.ai", "claude.com"]),
    (
        "/.claude.json",
        &["anthropic.com", "claude.ai", "claude.com"],
    ),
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
pub fn its_own(file: &str, to: &str) -> bool {
    let host = to.split([':', ' ']).next().unwrap_or("");
    let file = file.replace('\\', "/");
    OWN.iter().any(|(f, sites)| {
        file.contains(f)
            && sites
                .iter()
                .any(|s| host == *s || host.ends_with(&format!(".{s}")))
    })
}

/// What a process runs, as far as it matters here.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Program {
    /// The file the system started. The program cannot choose what this says, unlike its arguments.
    file: String,
    /// The script, when that file is an interpreter.
    script: String,
}

fn base(path: &str) -> &str {
    let name = path.rsplit(['/', '\\']).next().unwrap_or("");
    [".exe", ".cjs", ".mjs", ".js", ".py"]
        .iter()
        .find_map(|x| name.strip_suffix(x))
        .unwrap_or(name)
}

impl Program {
    pub fn started(&mut self, path: &str) {
        *self = Self {
            file: base(path).to_owned(),
            script: String::new(),
        };
    }

    pub fn args(&mut self, args: &[String]) {
        if self.file.is_empty()
            && let Some(first) = args.first()
        {
            base(first).clone_into(&mut self.file);
        }
        let interprets = ["node", "python", "ruby", "bash", "sh", "bun"]
            .iter()
            .any(|i| self.file.starts_with(i));
        if interprets && let Some(s) = args.iter().skip(1).find(|a| !a.starts_with('-')) {
            // `sh -c "cat .env"` runs no script. Its words are in the row of its arguments.
            let one = !s.contains(char::is_whitespace);
            base(if one { s } else { "" }).clone_into(&mut self.script);
        }
    }

    /// The name to say.
    pub fn name(&self) -> &str {
        if self.script.is_empty() {
            &self.file
        } else {
            &self.script
        }
    }

    /// Whether this file is what the program signs in with.
    pub fn signs_in_with(&self, path: &str) -> bool {
        is_for(self.name(), path)
    }
}

/// Where programs put files that are not meant to stay.
const TEMPORARY: &[&str] = &[
    "/tmp/",
    "/private/tmp/",
    "/var/tmp/",
    "/private/var/tmp/",
    "/var/folders/",
    "/private/var/folders/",
    "/dev/shm/",
];

/// Whether this is a temporary file of what the agent does. What an agent keeps there of its own work, such as all that a
/// command wrote, repeats what the recording has already.
pub fn is_temporary(path: &str) -> bool {
    let p = path.replace('\\', "/");
    let own = p.contains("/tasks/") && p.ends_with(".output");
    !own && (TEMPORARY.iter().any(|t| p.starts_with(t)) || p.contains("/AppData/Local/Temp/"))
}

/// Which temporary files got what was in a file with secrets. The name of one says nothing, and it is often gone before
/// anybody can look into it: then only where it came from tells what an agent read there.
#[derive(Debug, Default)]
pub struct Copies {
    /// The programs that only copy and read such files last, and which.
    carries: HashMap<u32, Vec<String>>,
    /// The temporary files that each process opened to write, before it read what goes there: `cat .env > /tmp/x`.
    writes: HashMap<u32, Vec<String>>,
    /// Each with the files that it got.
    holds: HashMap<String, Vec<String>>,
    /// Those that a process made, until it ends or somebody asks for them.
    fresh: Vec<(u32, String)>,
}

/// So many are remembered.
const MOST_COPIES: usize = 10_000;
/// Of one process: more is a program that writes many files.
const MOST_WRITES: usize = 20;

impl Copies {
    /// Whether this file has what was in one with secrets.
    pub fn holds(&self, path: &str) -> bool {
        self.holds.contains_key(path)
    }

    /// The files whose secrets it has.
    pub fn sources(&self, path: &str) -> &[String] {
        self.holds.get(path).map_or(&[], Vec::as_slice)
    }

    /// The files with secrets that this process made and that are still there.
    pub fn made_by(&mut self, pid: u32) -> Vec<String> {
        let mut all: Vec<_> = self
            .fresh
            .extract_if(.., |f| f.0 == pid)
            .map(|f| f.1)
            .collect();
        all.retain(|p| self.holds.contains_key(p));
        all
    }

    fn put(&mut self, pid: u32, path: &str, from: Vec<String>) {
        let had = self.holds.entry(path.to_owned()).or_default();
        for f in from {
            if had.len() < MOST_WRITES && !had.contains(&f) {
                had.push(f);
            }
        }
        if self.fresh.len() < MOST_COPIES && !self.fresh.iter().any(|f| f.1 == path) {
            self.fresh.push((pid, path.to_owned()));
        }
    }

    /// Follows what a program does. `reads_secrets`: this row reads a file with secrets in it.
    pub fn follow(&mut self, pid: u32, program: Option<&Program>, act: &Act, reads_secrets: bool) {
        match act {
            // `cp -r` goes on to the next file, whatever that one is.
            Act::Read { path } if routine(path) => _ = self.carries.remove(&pid),
            Act::Read { path } => {
                let name = program.map_or("", Program::name);
                let joins = matches!(name, "cat" | "gcat" | "base64" | "dd");
                let copies = joins || matches!(name, "cp" | "gcp" | "ditto" | "install");
                if !(copies && reads_secrets) {
                    self.carries.remove(&pid);
                } else if self.holds.len() < MOST_COPIES {
                    // A copy of a copy has what the first file had.
                    let mut from = self.holds.get(path).cloned();
                    let from = from.get_or_insert_with(|| vec![path.clone()]);
                    // One of these writes everything it reads into one file. `cp` begins the next file after each.
                    if joins {
                        for to in self.writes.get(&pid).cloned().unwrap_or_default() {
                            self.put(pid, &to, from.clone());
                        }
                    }
                    self.carries.insert(pid, std::mem::take(from));
                }
            }
            Act::Create { path } | Act::OpenWrite { path } if is_temporary(path) => {
                if matches!(act, Act::Create { .. }) {
                    self.holds.remove(path);
                }
                if let Some(from) = self.carries.get(&pid).cloned() {
                    self.put(pid, path, from);
                    return;
                }
                if self.writes.len() < MOST_COPIES || self.writes.contains_key(&pid) {
                    let of = self.writes.entry(pid).or_default();
                    if of.len() < MOST_WRITES && !of.contains(path) {
                        of.push(path.clone());
                    }
                }
            }
            Act::Rename { from, path } => {
                let held = self.holds.remove(from);
                let held = held.or_else(|| is_secret(from, None).then(|| vec![from.clone()]));
                self.holds.remove(path);
                if let Some(of) = held
                    && is_temporary(path)
                    && self.holds.len() < MOST_COPIES
                {
                    self.put(pid, path, of);
                }
            }
            Act::Delete { path } => _ = self.holds.remove(path),
            Act::End { .. } => {
                self.carries.remove(&pid);
                self.writes.remove(&pid);
            }
            _ => {}
        }
    }
}

/// The files a tool call asks to read, when they have secrets by their names. A command is not looked into: what it opens
/// is seen when it does.
pub fn asked_for<'a>(tool: &str, asks: &'a [String]) -> impl Iterator<Item = &'a str> {
    let tool = tool.to_ascii_lowercase();
    let reads = tool.contains("read") || tool == "view";
    asks.iter()
        .map(|a| a.trim())
        .filter(move |a| reads && !a.contains('\n') && is_secret(a, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn copied(program: &str, acts: &[Act]) -> Copies {
        let mut runs = Program::default();
        runs.started(program);
        let mut c = Copies::default();
        for act in acts {
            let secret =
                matches!(act, Act::Read { path } if is_secret(path, None) || c.holds(path));
            c.follow(7, Some(&runs), act, secret);
        }
        c
    }

    fn read(path: &str) -> Act {
        Act::Read { path: path.into() }
    }
    fn create(path: &str) -> Act {
        Act::Create { path: path.into() }
    }

    #[test]
    fn a_copy_knows_the_first_files_it_came_from() {
        let (a, b) = ("/w/.env", "/h/.aws/credentials");
        let (x, y) = ("/tmp/x", "/tmp/y");
        // `cat a b > x` has both, and a copy of that has them too.
        let mut c = copied("/bin/cat", &[create(x), read(a), read(b)]);
        assert_eq!(c.sources(x), [a, b]);
        let mut cp = Program::default();
        cp.started("/bin/cp");
        c.follow(8, Some(&cp), &read(x), true);
        c.follow(8, Some(&cp), &create(y), false);
        assert_eq!(c.sources(y), [a, b]);
        // Written anew by another copy, it has only that one.
        c.follow(9, Some(&cp), &read(b), true);
        c.follow(9, Some(&cp), &create(y), false);
        assert_eq!(c.sources(y), [b]);
        // Asked once, and only for what is still there.
        assert_eq!(c.made_by(7), [x]);
        assert!(c.made_by(7).is_empty());
        c.follow(9, Some(&cp), &Act::Delete { path: y.into() }, false);
        assert!(c.made_by(8).is_empty() && c.sources(y).is_empty());
        // The file itself was put there.
        let moves = Act::Rename {
            from: a.into(),
            path: x.into(),
        };
        assert_eq!(copied("/bin/mv", &[moves]).sources(x), [a]);
    }

    #[test]
    fn a_temporary_copy_of_a_file_with_secrets_has_them_too() {
        let holds = |program: &str, acts: &[Act], path| copied(program, acts).holds(path);
        let (env, x) = ("/w/.env", "/private/tmp/x1");
        assert!(holds("/bin/cp", &[read(env), create(x)], x));
        // The shell opened it before `cat` ran in the same process.
        assert!(holds("/bin/cat", &[create(x), read(env)], x));
        // A copy of the copy, and one under another name.
        let y = "/tmp/y";
        let moves = Act::Rename {
            from: x.into(),
            path: y.into(),
        };
        assert!(holds(
            "/bin/cp",
            &[read(env), create(x), read(x), create(y)],
            y
        ));
        assert!(holds("/bin/cp", &[read(env), create(x), moves], y));

        // A whole folder: only the one file has them.
        let folder = [
            read("/w/a"),
            create("/tmp/w/a"),
            read(env),
            create("/tmp/w/settings"),
            read("/w/node_modules/a/index.js"),
            create("/tmp/w/node_modules/a/index.js"),
            read("/w/b"),
            create("/tmp/w/b"),
        ];
        let c = copied("/bin/cp", &folder);
        assert!(c.holds("/tmp/w/settings") && !c.holds("/tmp/w/a") && !c.holds("/tmp/w/b"));
        assert!(!c.holds("/tmp/w/node_modules/a/index.js"));
        // What a program that read it writes is anything, and a file of the project is no temporary one.
        assert!(!holds("/usr/bin/node", &[read(env), create(x)], x));
        assert!(!holds(
            "/bin/cp",
            &[read(env), create("/w/copy")],
            "/w/copy"
        ));
        // Gone, or written anew.
        let gone = Act::Delete { path: x.into() };
        assert!(!holds("/bin/cp", &[read(env), create(x), gone], x));
        let anew = [read(env), create(x), read("/w/a"), create(x)];
        assert!(!holds("/bin/cp", &anew, x));
    }

    #[test]
    fn a_temporary_file_is_one_of_what_the_agent_does() {
        for p in [
            "/tmp/a",
            "/private/var/folders/zz/T/a",
            r"C:\Users\a\AppData\Local\Temp\x",
            "/tmp/claude-0/s/scratchpad/a",
        ] {
            assert!(is_temporary(p), "{p}");
        }
        for p in ["/w/tmp/a", "/tmp/claude-501/x/tasks/a.output", "/var/log/a"] {
            assert!(!is_temporary(p), "{p}");
        }
    }

    #[test]
    fn files_with_secrets_are_told_from_the_ones_that_only_look_like_it() {
        for p in [
            "/w/.env",
            "/w/.env.production",
            "C:\\w\\.env",
            "/h/.aws/credentials",
            "/h/.ssh/id_ed25519",
            "/w/tls.key",
            "/w/key.pem",
            "/w/store.kdbx",
            "/h/.gnupg/private-keys-v1.d/A.key",
            "/run/secrets/db",
            "/h/.cache/huggingface/token",
            "/proc/812/environ",
            "/etc/shadow",
            "/h/.config/gh/hosts.yml",
            "/h/.codex/auth.json",
            "/h/.cargo/credentials.toml",
            "/W/.ENV",
        ] {
            assert!(is_secret(p, None), "{p}");
        }
        for p in [
            "/w/.git/refs/heads/fix-token",
            "/w/.git/logs/refs/remotes/origin/rotate-secret",
            "/w/.git/worktrees/x/logs/refs/heads/api-key",
            "/h/.cache/uv/archive-v0/x/token.cpython-313.pyc",
            "/h/.cache/uv/archive-v0/x/credentials.py",
            "/w/docker/keycloak-common-passwords.txt",
            "/w/.env.example",
            "/w/src/main.rs",
            "/h/.ssh/id_ed25519.pub",
            "/h/.ssh/known_hosts",
            "/h/.ssh/config",
            "/h/.aws/config",
            "/h/.config/gh/config.yml",
            "/w/.env.template",
            "/h/.gnupg/pubring.kbx",
            "/w/ca.pem",
            "/w/node_modules/x/test/a.key",
            "/etc/ssl/certs/ca.pem",
            "/h/.cache/hub/tokenizer.json",
            "/h/Library/Keychains/login.keychain-db",
            "/proc/self/environ",
            "/proc/812/status",
        ] {
            assert!(!is_secret(p, None), "{p}");
        }
        // The text says more than the name.
        assert!(!is_secret("/w/.env", Some(false)) && is_secret("/w/ca.pem", Some(true)));
        assert!(is_secret("/w/store.p12", Some(false)));
        assert!(!is_secret("/w/a.rs", Some(true)));
        assert!(is_secret("/h/.codex/auth.json", Some(false)));
        assert!(!is_secret("/h/.npmrc", Some(false)));
        assert!(is_secret("/h/.aws/config", Some(true)));
        assert!(!is_secret("/h/.ssh/known_hosts", Some(true)));
    }

    fn program(path: &str, args: &[&str]) -> Program {
        let mut p = Program::default();
        p.started(path);
        p.args(&args.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>());
        p
    }

    #[test]
    fn a_program_that_signs_in_is_not_an_agent_that_looks() {
        assert!(program("/usr/bin/ssh", &["ssh", "host"]).signs_in_with("/h/.ssh/id_rsa"));
        let npm = program(
            "/usr/bin/node",
            &["node", "/usr/lib/npm/bin/npm-cli.js", "ci"],
        );
        assert!(npm.signs_in_with("/h/.npmrc") && !npm.signs_in_with("/h/.ssh/id_rsa"));
        assert_eq!(npm.name(), "npm-cli");
        // The first word is the caller's to choose, the file is not.
        assert!(!program("/usr/bin/cat", &["ssh", "x"]).signs_in_with("/h/.ssh/id_rsa"));
        assert!(!program("/usr/bin/cat", &["cat", ".env"]).signs_in_with("/w/.env"));
        let shell = program("/bin/bash", &["bash", "-c", "ssh x; cat .env"]);
        assert_eq!(shell.name(), "bash");
        // One that ran before the recorder has only its words.
        let mut p = Program::default();
        p.args(&["/opt/codex".into()]);
        assert_eq!(p.name(), "codex");
    }

    #[test]
    fn a_tool_may_open_what_is_beside_its_own_secrets() {
        let aws = program("/usr/bin/aws", &["aws", "s3", "ls"]);
        assert!(aws.signs_in_with("/h/.aws/credentials") && aws.signs_in_with("/h/.aws/config"));
        let gh = program("/usr/bin/gh", &["gh", "pr", "list"]);
        assert!(gh.signs_in_with("/h/.config/gh/hosts.yml"));
        assert!(!gh.signs_in_with("/h/.aws/config") && !gh.signs_in_with("/w/.env"));
    }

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

    #[test]
    fn an_agent_signs_in_with_its_own_file_only() {
        assert!(agent_signs_in_with(
            "Claude Code",
            "/h/.claude/.credentials.json"
        ));
        assert!(agent_signs_in_with("Codex", "/h/.codex/auth.json"));
        assert!(!agent_signs_in_with("Claude Code", "/h/.codex/auth.json"));
        assert!(!agent_signs_in_with("Claude Code", "/h/.aws/credentials"));
        assert!(!agent_signs_in_with("my-agent", "/h/.codex/auth.json"));
    }

    #[test]
    fn a_call_to_read_a_secret_names_it() {
        let asks = ["/w/.env".to_owned(), "(limit)".into(), "/w/a.rs".into()];
        let of = |tool| asked_for(tool, &asks).collect::<Vec<_>>();
        assert_eq!(of("Read"), ["/w/.env"]);
        assert_eq!(of("view"), ["/w/.env"]);
        assert!(of("Write").is_empty());
    }
}
