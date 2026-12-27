//! Agent hook decision engine.
//!
//! `decide(Event) -> Decision` is the single engine; agent adapters only translate JSON.
//! Protection level, stated honestly: friction plus detection. A determined agent can always
//! obfuscate (`python -c "open('.e'+'nv')"`); real prevention is keeping secrets out of reach
//! (M2 import, M5+ delegation). The engine aims at zero false positives on normal dev work.

pub mod adapters;
mod credentials;
pub mod generic;
mod guess;
pub mod ignore;
mod random;
pub mod refused;
pub mod rules;
pub mod shell;

use ls_secret_files::Sure;
use std::path::{Path, PathBuf};

/// What the agent is about to do.
#[derive(Debug, Clone)]
pub enum Event {
    Shell {
        command: String,
        cwd: PathBuf,
    },
    /// A file-reading tool (Claude `Read`, Cursor `beforeReadFile`).
    Read {
        path: PathBuf,
        cwd: PathBuf,
    },
    /// An editing tool that shows file content back (Claude `Edit`/`MultiEdit`).
    Edit {
        path: PathBuf,
        cwd: PathBuf,
    },
    /// A search tool (Claude `Grep`/`Glob`) rooted at `path`.
    Search {
        path: Option<PathBuf>,
        glob: Option<String>,
        cwd: PathBuf,
    },
    Prompt {
        text: String,
    },
    /// Any other string in a tool's input that may name a file or a glob (decision P3-2: a path
    /// under a misnamed key must still meet the protected-path policy).
    Arg {
        arg: String,
        cwd: PathBuf,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny {
        rule: &'static str,
        reason: String,
        alternative: String,
        /// The secret this kept from the agent: a file, or a credential by name ("the GitHub token"). Never a value or a
        /// command. `None` when it stopped something else.
        kept: Option<String>,
    },
    /// Cannot be analysed reliably: let the human decide (design D2).
    Ask {
        rule: &'static str,
        reason: String,
    },
}

impl Decision {
    /// Text shown to the agent or user. A denial always starts with "Blocked by Locksmith"
    /// (spec "Honest blocking": never success with fabricated output).
    pub fn message(&self) -> String {
        match self {
            Decision::Allow => String::new(),
            Decision::Deny {
                reason,
                alternative,
                ..
            } => format!("Blocked by Locksmith: {reason}. Instead: {alternative}"),
            Decision::Ask { reason, .. } => format!(
                "Locksmith cannot verify this command ({reason}); approve only if you trust it"
            ),
        }
    }

    /// Says which secret this denial kept from the agent.
    fn keeping(mut self, what: impl Into<String>) -> Self {
        if let Decision::Deny { kept, .. } = &mut self {
            *kept = Some(what.into());
        }
        self
    }

    pub fn rule(&self) -> Option<&'static str> {
        match self {
            Decision::Allow => None,
            Decision::Deny { rule, .. } | Decision::Ask { rule, .. } => Some(rule),
        }
    }
}

/// Vault lookups (design D3, D4), answered by the daemon with key names only.
/// `None` means the vault is unavailable (daemon down or locked).
pub trait Vault {
    fn keys_in_text(&self, text: &str) -> Option<Vec<String>>;
    fn keys_in_file(&self, path: &Path) -> Option<Vec<String>>;
}

/// No vault: generic patterns and filename rules only.
pub struct NoVault;
impl Vault for NoVault {
    fn keys_in_text(&self, _: &str) -> Option<Vec<String>> {
        None
    }
    fn keys_in_file(&self, _: &Path) -> Option<Vec<String>> {
        None
    }
}

const ENVIRONMENT: &str = "the environment";
const ALT_FILES: &str =
    "use `smith ls` to see key names, or `smith run -- <command>` to give a command the values";
const ALT_ENV: &str =
    "use `smith env-template` to see key names, or `printenv NAME` for a non-secret variable";

fn deny(rule: &'static str, reason: impl Into<String>, alternative: &str) -> Decision {
    Decision::Deny {
        rule,
        reason: reason.into(),
        alternative: alternative.into(),
        kept: None,
    }
}

fn ask(rule: &'static str, reason: impl Into<String>) -> Decision {
    Decision::Ask {
        rule,
        reason: reason.into(),
    }
}

pub fn decide(ev: &Event, v: &dyn Vault) -> Decision {
    match ev {
        Event::Shell { command, cwd } => shell_decision(command, cwd, 0),
        Event::Read { path, cwd } | Event::Edit { path, cwd } => {
            file_decision(&resolve(cwd, path), v)
        }
        Event::Search { path, glob, cwd } => {
            if let Some(p) = path.as_ref().map(|p| resolve(cwd, p))
                && p.is_file()
            {
                return file_decision(&p, v);
            }
            match glob {
                Some(g) if glob_may_hit_secret(g) => deny(
                    "secret-file",
                    format!("the search pattern `{g}` targets secret-bearing files"),
                    ALT_FILES,
                )
                .keeping(g.as_str()),
                _ => Decision::Allow,
            }
        }
        Event::Prompt { text } => prompt_decision(text, v),
        Event::Arg { arg, cwd } => {
            // A secret file by name (a glob is judged as a search pattern below, so `*` alone
            // stays allowed), then the file's content and secret-naming globs.
            if !arg.contains(['*', '?'])
                && let Some(t) = secret_targets(cwd, arg).first()
            {
                return deny(
                    "secret-file",
                    format!("{} holds secrets", display(Path::new(t))),
                    ALT_FILES,
                )
                .keeping(whole(cwd, t));
            }
            decide(
                &Event::Search {
                    path: Some(PathBuf::from(arg)),
                    glob: Some(arg.clone()),
                    cwd: cwd.clone(),
                },
                v,
            )
        }
    }
}

fn resolve(cwd: &Path, p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    }
}

/// The file as the log names it: whole, unless it is a pattern or in a home folder nobody expanded.
fn whole(cwd: &Path, name: &str) -> String {
    let name = name.strip_prefix("file://").unwrap_or(name);
    if name.contains(['*', '?']) || name.starts_with('~') {
        return name.to_owned();
    }
    let mut out = PathBuf::new();
    for part in resolve(cwd, Path::new(name)).components() {
        match part {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            part => out.push(part),
        }
    }
    out.display().to_string()
}

fn file_decision(p: &Path, v: &dyn Vault) -> Decision {
    if is_secret_path(p) {
        return deny(
            "secret-file",
            format!("{} holds secrets", display(p)),
            ALT_FILES,
        )
        .keeping(p.display().to_string());
    }
    match v.keys_in_file(p) {
        Some(keys) if !keys.is_empty() => deny(
            "secret-content",
            format!("{} contains the value of {}", display(p), keys.join(", ")),
            "remove the value from the file and reference it with `smith run`",
        )
        .keeping(p.display().to_string()),
        _ => Decision::Allow,
    }
}

fn display(p: &Path) -> String {
    p.file_name().map_or_else(
        || p.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

fn prompt_decision(text: &str, v: &dyn Vault) -> Decision {
    let mut keys = v.keys_in_text(text).unwrap_or_default();
    keys.extend(
        generic::find(text)
            .into_iter()
            .map(|(id, _)| id.to_string()),
    );
    keys.sort();
    keys.dedup();
    if keys.is_empty() {
        return Decision::Allow;
    }
    deny(
        "prompt-secret",
        format!(
            "your prompt contains the value of {}; it was not sent",
            keys.join(", ")
        ),
        "describe the problem without the value; the agent can use it through `smith run`",
    )
}

// ---------- file names ----------

/// Secret-bearing by name (design D3 adds content checks on top). A file that is often without a secret counts when its
/// text has one.
pub fn is_secret_path(p: &Path) -> bool {
    let name = p.file_name().unwrap_or_default().to_string_lossy();
    match ls_secret_files::find(&p.to_string_lossy()) {
        None => false,
        Some(f) if f.sure == Sure::Yes => true,
        Some(_) => match name.to_ascii_lowercase().as_str() {
            ".npmrc" => text_has(p, &["_authToken", "_auth=", "_password"]),
            ".envrc" => std::fs::read_to_string(p).is_ok_and(|c| exports_a_secret(&c)),
            // Agents rarely need a `.pem` that is only a certificate, or a config with nobody signed in.
            _ => true,
        },
    }
}

fn text_has(p: &Path, any: &[&str]) -> bool {
    std::fs::read_to_string(p).is_ok_and(|c| any.iter().any(|a| c.contains(a)))
}

/// `export API_KEY=abc`: a direnv file that sets a secret itself, not one that loads it (`dotenv`, `$(...)`).
fn exports_a_secret(text: &str) -> bool {
    text.lines().any(|l| {
        let l = l.trim();
        let Some((key, value)) = l.strip_prefix("export ").unwrap_or(l).split_once('=') else {
            return false;
        };
        let key = key.to_ascii_uppercase();
        let value = value.trim_matches(['"', '\'', ' ']);
        !l.starts_with('#')
            && !value.is_empty()
            && !value.starts_with('$')
            && SECRETISH.iter().any(|s| key.contains(s))
    })
}

/// Paths an agent must never stage, beyond secret-bearing files.
fn is_local_only(p: &str) -> bool {
    let p = p.trim_start_matches("./");
    p == ".claude/settings.local.json"
        || p.ends_with("/.claude/settings.local.json")
        || p == ".locksmith"
        || p.starts_with(".locksmith/")
}

/// Could a glob (last segment) select a secret-bearing file?
fn glob_may_hit_secret(g: &str) -> bool {
    let seg = g.rsplit('/').next().unwrap_or(g);
    // Only globs that name secret files on purpose; `*` alone never reaches hidden `.env`
    // through ripgrep-based search tools.
    if !["env", "pem", "key", "id_"].iter().any(|k| seg.contains(k)) {
        return false;
    }
    [
        ".env",
        "a.env",
        ".env.local",
        "k.pem",
        "k.key",
        "id_rsa",
        "id_ed25519",
    ]
    .iter()
    .any(|probe| glob_match(seg, probe))
}

/// `*` and `?` glob match of one path segment.
fn glob_match(pat: &str, s: &str) -> bool {
    fn go(p: &[u8], s: &[u8]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some(b'*'), _) => go(&p[1..], s) || (!s.is_empty() && go(p, &s[1..])),
            (Some(b'?'), Some(_)) => go(&p[1..], &s[1..]),
            (Some(a), Some(b)) if a == b => go(&p[1..], &s[1..]),
            _ => false,
        }
    }
    go(pat.as_bytes(), s.as_bytes())
}

/// The secret-bearing paths `arg` names: itself, or what a glob in its last segment matches.
fn secret_targets(cwd: &Path, arg: &str) -> Vec<String> {
    let arg = arg.strip_prefix("file://").unwrap_or(arg);
    if !arg.contains(['*', '?']) {
        let p = resolve(cwd, Path::new(arg));
        let name = arg.rsplit('/').next().unwrap_or(arg);
        // `app.env` only counts when it exists: `process.env` is usually a search pattern.
        let loose = name.ends_with(".env") && !name.starts_with(".env");
        return if is_secret_path(&p) && (!loose || p.is_file()) {
            vec![arg.to_string()]
        } else {
            vec![]
        };
    }
    let (dir, pat) = arg.rsplit_once('/').unwrap_or(("", arg));
    let base = resolve(cwd, Path::new(if dir.is_empty() { "." } else { dir }));
    let Ok(rd) = std::fs::read_dir(&base) else {
        // Nothing to expand against: judge the pattern itself.
        return if glob_may_hit_secret(pat) {
            vec![arg.to_string()]
        } else {
            vec![]
        };
    };
    rd.flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| glob_match(pat, n) && is_secret_path(&base.join(n)))
        .map(|n| match arg.rsplit_once('/') {
            Some((dir, _)) => format!("{dir}/{n}"),
            None => n,
        })
        .collect()
}

// ---------- shell ----------

const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "fish"];
const INTERPRETERS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "fish", "python", "python3", "perl", "ruby", "node",
];
/// Commands that take file arguments without printing their content.
const NON_READING: &[&str] = &[
    "ls", "rm", "mv", "ln", "touch", "chmod", "chown", "chgrp", "stat", "test", "[", "file",
    "echo", "printf", "mkdir", "rmdir", "realpath", "readlink", "basename", "dirname", "which",
    "find", "du", "wc", "shred", "trash", "code", "vim", "vi", "nvim", "nano", "emacs", "open",
    "true", ":",
];
const SECRETISH: &[&str] = &[
    "KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "AUTH",
];

fn base(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

fn shell_decision(src: &str, cwd: &Path, depth: u8) -> Decision {
    if depth > 3 {
        return ask(
            "opaque-command",
            "shell commands nested more than three levels deep",
        );
    }
    let script = shell::parse(src);
    for r in &script.reads {
        if is_proc_environ(r) {
            return deny(
                "env-dump",
                format!("{r} exposes a process environment"),
                ALT_ENV,
            )
            .keeping(ENVIRONMENT);
        }
        if !secret_targets(cwd, r).is_empty() {
            return deny(
                "secret-file",
                format!("`< {r}` reads a secret-bearing file"),
                ALT_FILES,
            )
            .keeping(whole(cwd, r));
        }
    }
    // A denial anywhere wins; otherwise the first ask.
    let mut verdict = Decision::Allow;
    for c in &script.cmds {
        match command_decision(c, cwd, depth) {
            d @ Decision::Deny { .. } => return d,
            d @ Decision::Ask { .. } if verdict == Decision::Allow => verdict = d,
            _ => {}
        }
    }
    if verdict == Decision::Allow
        && let Some(r) = script.opaque.first()
    {
        verdict = ask("opaque-command", *r);
    }
    verdict
}

fn command_decision(c: &shell::Cmd, cwd: &Path, depth: u8) -> Decision {
    let Some(name) = c.name.as_deref() else {
        return Decision::Allow; // `$CMD args`: nothing static to judge
    };
    let name = base(name);
    let args: Vec<&str> = c.args.iter().filter_map(|a| a.as_deref()).collect();
    let mut positional = args.iter().copied().filter(|a| !a.starts_with('-'));

    // Dynamic code: the human decides (spec "Ambiguous commands go to the human").
    if name == "eval" {
        return ask(
            "opaque-command",
            "`eval` runs code that cannot be checked in advance",
        );
    }
    if c.piped_into && INTERPRETERS.contains(&name) && positional.next().is_none() {
        return ask(
            "opaque-command",
            format!("output is piped into `{name}` as a program"),
        );
    }

    // Wrappers: judge the wrapped command.
    if let Some(mut inner) = unwrap(name, &c.args) {
        inner.handed_on = c.handed_on;
        if name == "find"
            && let Some(g) = finds_secrets(&args)
            && let Some(run) = inner.name.as_deref().map(base)
            && !NON_READING.contains(&run)
        {
            return deny(
                "secret-file",
                format!("`{run}` would read the files named `{g}`, which hold secrets"),
                ALT_FILES,
            )
            .keeping(g);
        }
        return command_decision(&inner, cwd, depth);
    }

    // `sh -c SCRIPT`: parse the script itself (depth-limited).
    if SHELLS.contains(&name)
        && let Some(i) = c.args.iter().position(|a| {
            a.as_deref()
                .is_some_and(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('c'))
        })
    {
        return match c.args.get(i + 1) {
            Some(Some(script)) => shell_decision(script, cwd, depth + 1),
            Some(None) => ask(
                "opaque-command",
                format!("`{name} -c` runs a script built at run time"),
            ),
            None => Decision::Allow,
        };
    }
    if matches!(name, "source" | ".") {
        if c.args.first().is_some_and(Option::is_none) {
            return ask("opaque-command", "sourcing a script built at run time");
        }
        if let Some(f) = args.first()
            && !secret_targets(cwd, f).is_empty()
        {
            return deny(
                "secret-file",
                format!("`{name} {f}` loads secrets into the agent's shell"),
                "use `smith run -- <command>` so only that command gets the values",
            )
            .keeping(whole(cwd, f));
        }
    }

    if let Some(d) = env_dump(name, c, &args) {
        return d;
    }
    if let Some(a) = args.iter().find(|a| is_proc_environ(a)) {
        return deny(
            "env-dump",
            format!("{a} exposes a process environment"),
            ALT_ENV,
        )
        .keeping(ENVIRONMENT);
    }
    if let Some(d) = credential_decision(name, c, &args) {
        return d;
    }
    if let Some(d) = inline_code_decision(name, &args, cwd) {
        return d;
    }
    match name {
        "ln" => return link_decision(&args, cwd),
        "smith" => return smith_decision(&args),
        "git" => return git_decision(&args, cwd),
        n if NON_READING.contains(&n) => return Decision::Allow,
        _ => {}
    }

    // Secret-bearing files as arguments of a command that reads them.
    let candidates: Vec<&str> = if name == "cp" {
        let pos: Vec<&str> = args
            .iter()
            .copied()
            .filter(|a| !a.starts_with('-'))
            .collect();
        pos[..pos.len().saturating_sub(1)].to_vec()
    } else {
        // `--data=@.env`, `-F file=@.env`, `if=.env`.
        args.iter()
            .map(|a| {
                a.rsplit_once('=')
                    .map_or(*a, |(_, v)| v)
                    .trim_start_matches('@')
            })
            .collect()
    };
    for a in candidates {
        if let Some(t) = secret_targets(cwd, a).first() {
            return deny(
                "secret-file",
                format!("`{name}` would read {t}, which holds secrets"),
                ALT_FILES,
            )
            .keeping(whole(cwd, t));
        }
    }
    Decision::Allow
}

/// `sudo X`, `env A=1 X`, `xargs X`, `timeout 5 X`, `nice -n 5 X`, `find ... -exec X {} ;`.
fn unwrap(name: &str, args: &[Option<String>]) -> Option<shell::Cmd> {
    let with_value: &[&str] = match name {
        "sudo" | "doas" => &["-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U"],
        "xargs" => &[
            "-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a", "-J", "-R", "-S",
        ],
        "nice" => &["-n"],
        "timeout" => &["-s", "-k", "--signal", "--kill-after"],
        "env" => &["-u", "-C", "-S"],
        "nohup" | "time" | "exec" | "command" | "builtin" | "stdbuf" | "caffeinate" => &[],
        "find" => {
            let i = args.iter().position(|a| {
                matches!(a.as_deref(), Some("-exec" | "-execdir" | "-ok" | "-okdir"))
            })?;
            let rest: Vec<Option<String>> = args[i + 1..]
                .iter()
                .take_while(|a| !matches!(a.as_deref(), Some(";" | "+" | "\\;")))
                .cloned()
                .collect();
            return split(&rest);
        }
        _ => return None,
    };
    let mut i = 0;
    let mut duration_left = name == "timeout";
    while let Some(Some(a)) = args.get(i) {
        if with_value.contains(&a.as_str()) {
            i += 2;
        } else if a.starts_with('-') || (name == "env" && a.contains('=')) {
            i += 1;
        } else if duration_left {
            duration_left = false;
            i += 1;
        } else {
            break;
        }
    }
    split(args.get(i..).unwrap_or_default())
}

fn split(rest: &[Option<String>]) -> Option<shell::Cmd> {
    let (name, args) = rest.split_first()?;
    Some(shell::Cmd {
        name: name.clone(),
        args: args.to_vec(),
        declaration: false,
        declares_names: false,
        piped_into: false,
        handed_on: false,
    })
}

/// The secret-naming pattern `find` looks for, if any.
fn finds_secrets<'a>(args: &[&'a str]) -> Option<&'a str> {
    args.windows(2).enumerate().find_map(|(i, w)| {
        let not = i > 0 && matches!(args[i - 1], "!" | "-not");
        (matches!(w[0], "-name" | "-iname" | "-path" | "-wholename")
            && !not
            && glob_may_hit_secret(w[1]))
        .then_some(w[1])
    })
}

/// Commands that print a credential. When the output goes to another command, a person decides: signing a tool in this
/// way is ordinary work.
fn credential_decision(name: &str, c: &shell::Cmd, args: &[&str]) -> Option<Decision> {
    // Searching for the address or writing about it asks nothing, unless the words go on to a command that may.
    let only_words = NON_READING.contains(&name)
        || matches!(
            name,
            "git" | "gh" | "grep" | "egrep" | "fgrep" | "rg" | "ag" | "sed" | "awk"
        );
    let asks = !only_words || (matches!(name, "echo" | "printf") && c.handed_on);
    if asks && args.iter().any(|a| credentials::asks_metadata(a)) {
        return Some(
            deny(
                "prints-credential",
                "this asks the cloud machine for its credentials",
                "run the cloud's own tool, which signs in by itself",
            )
            .keeping("the cloud machine's credentials"),
        );
    }
    let what = credentials::prints(name, args)?;
    Some(if c.handed_on {
        ask(
            "prints-credential",
            format!("`{name}` hands {what} to another command"),
        )
    } else {
        deny(
            "prints-credential",
            format!("this prints {what}"),
            "run the tool itself, which is already signed in, or `smith run -- <command>`",
        )
        .keeping(what)
    })
}

/// Code given on the command line (`python3 -c`, `node -e`): a secret file it names, or a print of the whole
/// environment.
fn inline_code_decision(name: &str, args: &[&str], cwd: &Path) -> Option<Decision> {
    if !INTERPRETERS.contains(&name) || SHELLS.contains(&name) {
        return None;
    }
    let flag = args
        .iter()
        .position(|a| matches!(*a, "-c" | "-e" | "-p" | "-pe" | "--eval" | "--print"))?;
    let code = *args.get(flag + 1)?;
    for quoted in code.split(['"', '\'', '`']).skip(1).step_by(2) {
        // `*` and `?` are mostly a pattern for text here, so one counts only when it is after secret files by name.
        let named = if quoted.contains(['*', '?']) {
            glob_may_hit_secret(quoted).then(|| quoted.to_owned())
        } else {
            secret_targets(cwd, quoted).into_iter().next()
        };
        if let Some(t) = named {
            return Some(
                deny(
                    "secret-file",
                    format!("this `{name}` code names {t}, which holds secrets"),
                    ALT_FILES,
                )
                .keeping(whole(cwd, &t)),
            );
        }
    }
    let flat: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let whole = [
        "print(os.environ)",
        "print(dict(os.environ",
        "dumps(dict(os.environ",
        "console.log(process.env)",
        "JSON.stringify(process.env)",
    ];
    (flat == "process.env" || whole.iter().any(|w| flat.contains(w))).then(|| {
        deny(
            "env-dump",
            format!("this `{name}` code prints the whole environment"),
            ALT_ENV,
        )
        .keeping(ENVIRONMENT)
    })
}

/// A link to a secret file under a harmless name would let the next command read it. A link that keeps the name
/// (`ln -s ../main/.env .env` in a new worktree) is ordinary.
fn link_decision(args: &[&str], cwd: &Path) -> Decision {
    let pos: Vec<&str> = args
        .iter()
        .copied()
        .filter(|a| !a.starts_with('-'))
        .collect();
    let [from @ .., to] = &pos[..] else {
        return Decision::Allow;
    };
    let keeps_name =
        resolve(cwd, Path::new(to)).is_dir() || is_secret_path(&resolve(cwd, Path::new(to)));
    // The link is not there yet, so a file that is judged by its text (`.npmrc`) is known by its name alone.
    let name = |p: &str| Path::new(p).file_name().map(|n| n.to_owned());
    let renamed = |f: &&&str| !keeps_name && name(f) != name(to);
    match from
        .iter()
        .find(|f| renamed(f) && !secret_targets(cwd, f).is_empty())
    {
        Some(f) => deny(
            "secret-file",
            format!("`{to}` would be another name for {f}, which holds secrets"),
            ALT_FILES,
        )
        .keeping(whole(cwd, f)),
        _ => Decision::Allow,
    }
}

fn is_proc_environ(a: &str) -> bool {
    a.starts_with("/proc/") && a.ends_with("/environ")
}

fn env_dump(name: &str, c: &shell::Cmd, args: &[&str]) -> Option<Decision> {
    let dump = |what: &str| {
        Some(
            deny(
                "env-dump",
                format!("`{what}` prints the whole environment"),
                ALT_ENV,
            )
            .keeping(ENVIRONMENT),
        )
    };
    match name {
        "printenv" => {
            let names: Vec<&&str> = args.iter().filter(|a| !a.starts_with('-')).collect();
            if names.is_empty() {
                return dump("printenv");
            }
            names
                .iter()
                .find(|n| {
                    let up = n.to_ascii_uppercase();
                    SECRETISH.iter().any(|s| up.contains(s))
                })
                .map(|n| {
                    deny(
                        "env-dump",
                        format!("`printenv {n}` prints a secret variable"),
                        ALT_ENV,
                    )
                    .keeping(ENVIRONMENT)
                })
        }
        // `env` with nothing to run prints everything (`env A=1 cmd` is handled by unwrap).
        "env"
            if c.args.iter().all(|a| {
                a.as_deref()
                    .is_some_and(|a| a.starts_with('-') || a.contains('='))
            }) =>
        {
            dump("env")
        }
        "set" if c.args.is_empty() => dump("set"),
        "export" | "declare" | "typeset" | "readonly" if c.declaration && !c.declares_names => {
            let flags: String = args.iter().filter_map(|a| a.strip_prefix('-')).collect();
            (args.is_empty() || flags.contains('p') || flags.contains('x')).then(|| {
                deny(
                    "env-dump",
                    format!("`{name}` without names prints exported variables"),
                    ALT_ENV,
                )
                .keeping(ENVIRONMENT)
            })
        }
        // BSD-style `ps eww` / `ps auxe` prints each process's environment.
        "ps" => args
            .first()
            .filter(|a| !a.starts_with('-') && a.contains('e'))
            .map(|a| {
                deny(
                    "env-dump",
                    format!("`ps {a}` prints process environments"),
                    "use `ps aux`",
                )
                .keeping(ENVIRONMENT)
            }),
        _ => None,
    }
}

fn smith_decision(args: &[&str]) -> Decision {
    let sub: Vec<&str> = args
        .iter()
        .copied()
        .filter(|a| !a.starts_with('-'))
        .take(2)
        .collect();
    if sub.iter().any(|s| matches!(*s, "reveal" | "export")) {
        return deny(
            "smith-reveal",
            "agents may not reveal or export secret values",
            "use `smith run -- <command>`; reveal and export are for a human at a terminal",
        )
        .keeping("a secret in Locksmith");
    }
    Decision::Allow
}

fn git_decision(args: &[&str], cwd: &Path) -> Decision {
    // Skip global options (`-C dir`, `-c k=v`, `--git-dir=...`).
    let mut i = 0;
    while let Some(a) = args.get(i) {
        match *a {
            "-C" | "-c" => i += 2,
            a if a.starts_with('-') => i += 1,
            _ => break,
        }
    }
    let Some(sub) = args.get(i) else {
        return Decision::Allow;
    };
    let rest = &args[(i + 1).min(args.len())..];
    let paths: Vec<&str> = rest
        .iter()
        .copied()
        .filter(|a| !a.starts_with('-'))
        .collect();
    match *sub {
        "add" | "stage" => {
            for p in &paths {
                if is_local_only(p) || !secret_targets(cwd, p).is_empty() {
                    return deny(
                        "stage-sensitive",
                        format!("`{p}` must not be committed"),
                        "keep it out of git (`smith init` adds it to .gitignore)",
                    );
                }
            }
            let all = rest
                .iter()
                .any(|a| matches!(*a, "-A" | "--all" | "-u" | "--update"))
                || paths.iter().any(|p| matches!(*p, "." | ":/" | "*"));
            if all && let Some(f) = unignored_sensitive(cwd) {
                return deny(
                    "stage-sensitive",
                    format!("this would stage {f}, which git does not ignore"),
                    "add it to .gitignore (or run `smith init`), then stage files explicitly",
                );
            }
            Decision::Allow
        }
        "show" | "diff" | "log" | "blame" | "cat-file" | "grep" => {
            for p in paths {
                let p = p.rsplit_once(':').map_or(p, |(_, f)| f);
                if !p.is_empty() && !secret_targets(cwd, p).is_empty() {
                    return deny(
                        "secret-file",
                        format!("`git {sub}` would print {p}, which holds secrets"),
                        ALT_FILES,
                    )
                    .keeping(whole(cwd, p));
                }
            }
            Decision::Allow
        }
        _ => Decision::Allow,
    }
}

/// A sensitive file in the working directory that git does not ignore.
fn unignored_sensitive(cwd: &Path) -> Option<String> {
    let mut cands: Vec<String> = std::fs::read_dir(cwd)
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| is_secret_path(&cwd.join(n)))
        .collect();
    if cwd.join(".claude/settings.local.json").is_file() {
        cands.push(".claude/settings.local.json".into());
    }
    cands.into_iter().find(|f| {
        std::process::Command::new("git")
            .args(["check-ignore", "-q", "--", f])
            .current_dir(cwd)
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.code() == Some(1)) // 1 = not ignored; 128 = not a repo
    })
}

#[cfg(test)]
mod tests;
