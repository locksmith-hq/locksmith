//! Which programs are agents. A program the list does not know is recorded by naming it (`--agent my-agent`) or by
//! starting it with `locksmith-agent-audit run`, whatever framework it is built with.

/// The program or script names agents start under.
pub const KNOWN: &[(&str, &str)] = &[
    ("claude", "Claude Code"),
    ("codex", "Codex"),
    ("gemini", "Gemini CLI"),
    ("opencode", "OpenCode"),
    ("cline", "Cline"),
    ("cursor-agent", "Cursor"),
    ("Cursor", "Cursor"),
    ("cursor", "Cursor"),
    ("copilot", "Copilot"),
    ("kiro-cli", "Kiro"),
    ("kiro", "Kiro"),
    ("Kiro", "Kiro"),
    ("windsurf", "Windsurf"),
    ("Windsurf", "Windsurf"),
    ("devin", "Devin"),
    ("agy", "Antigravity"),
    ("antigravity", "Antigravity"),
    ("Antigravity", "Antigravity"),
    // Its cloud machines: the agent itself runs elsewhere, and each of its tools is started through this program.
    ("vsock-ssh-listener", "Antigravity"),
    ("goose", "Goose"),
    ("goosed", "Goose"),
    ("aider", "Aider"),
    ("amp", "Amp"),
    ("crush", "Crush"),
    ("droid", "Droid"),
    ("qwen", "Qwen Code"),
    ("openhands", "OpenHands"),
    ("cn", "Continue"),
    ("auggie", "Auggie"),
    ("kilo", "Kilo Code"),
    ("kilocode", "Kilo Code"),
    ("junie", "Junie"),
    ("hermes", "Hermes"),
    ("interpreter", "Open Interpreter"),
    ("sweagent", "SWE-agent"),
    ("mini-swe-agent", "SWE-agent"),
    ("crewai", "CrewAI"),
    ("langgraph", "LangGraph"),
    ("autogenstudio", "AutoGen"),
    ("mastra", "Mastra"),
    ("adk", "Agent Development Kit"),
];

/// Programs of [`KNOWN`] that run only in a machine which an agent has to itself, with nobody else's work in it.
pub const OWN_MACHINE: &[&str] = &["vsock-ssh-listener"];

/// Longest name the Linux part compares, with its end mark.
pub const NAME_MAX: usize = 32;
/// How many arguments are looked at: `node /usr/bin/codex`, `python -m crewai`.
pub const LOOK_AT: usize = 3;

#[derive(Debug, Clone)]
pub struct Agents {
    extra: Vec<String>,
}

impl Agents {
    /// The known agents and the names a person added.
    pub fn new(extra: &[String]) -> Self {
        Self {
            extra: extra.to_vec(),
        }
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        KNOWN
            .iter()
            .map(|k| k.0)
            .chain(self.extra.iter().map(String::as_str))
    }

    fn label(&self, name: &str) -> Option<&str> {
        let n = name.rsplit(['/', '\\']).next()?;
        let n = [".exe", ".cmd", ".ps1", ".js", ".mjs", ".cjs", ".py"]
            .iter()
            .find_map(|e| n.strip_suffix(e))
            .unwrap_or(n);
        self.extra
            .iter()
            .find(|e| *e == n)
            .map(String::as_str)
            .or_else(|| KNOWN.iter().find(|k| k.0 == n).map(|k| k.1))
    }

    /// The agent a program is, from its file and its first arguments. An argument counts only when it is the script an
    /// interpreter runs: `vim codex` is not an agent.
    pub fn of(&self, program: &str, args: &[String]) -> Option<&str> {
        if let Some(l) = self.label(program) {
            return Some(l);
        }
        if let Some(l) = args.first().and_then(|a| self.label(a)) {
            return Some(l);
        }
        if !is_interpreter(program) && !args.first().is_some_and(|a| is_interpreter(a)) {
            return None;
        }
        // The script is the first argument that is not an option; `-m name` names a Python module.
        let script = args
            .iter()
            .skip(1)
            .take(LOOK_AT)
            .find(|a| !a.starts_with('-'))?;
        self.label(script).or_else(|| self.packaged(script))
    }

    /// `.../node_modules/@openai/codex/bin/start.js`: the folder names say it when the script's own name does not.
    fn packaged(&self, script: &str) -> Option<&str> {
        let mut parts = script
            .split(['/', '\\'])
            .skip_while(|p| *p != "node_modules" && *p != "site-packages")
            .skip(1);
        let first = parts.next()?;
        self.label(if first.starts_with('@') {
            parts.next()?
        } else {
            first
        })
    }
}

pub fn is_interpreter(program: &str) -> bool {
    let n = program.rsplit(['/', '\\']).next().unwrap_or(program);
    let n = n
        .strip_suffix(".exe")
        .unwrap_or(n)
        .trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    matches!(
        n,
        "node"
            | "python"
            | "bun"
            | "deno"
            | "ruby"
            | "uv"
            | "uvx"
            | "npx"
            | "tsx"
            | "sh"
            | "bash"
            | "dash"
            | "zsh"
            | "ksh"
            | "fish"
            | "env"
            | "perl"
            | "php"
            | "osascript"
            | "pwsh"
            | "powershell"
            | "cmd"
    )
}

/// Whether what follows this option is the program itself: `perl -ne '…'`, `python -c '…'`.
fn is_code(interpreter: &str, option: &str) -> bool {
    let Some(short) = option.strip_prefix('-') else {
        return false;
    };
    let letters = !short.starts_with('-') && short.bytes().all(|b| b.is_ascii_alphanumeric());
    let ends = |c: &[char]| letters && short.ends_with(c);
    match interpreter.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.') {
        "perl" => ends(&['e', 'E']),
        "ruby" | "osascript" => ends(&['e']),
        "node" | "bun" | "tsx" => ends(&['e', 'p']) || matches!(option, "--eval" | "--print"),
        "php" => ends(&['r']),
        "python" | "sh" | "bash" | "dash" | "zsh" | "ksh" | "fish" => ends(&['c']),
        _ => false,
    }
}

/// How many arguments [`runs`] looks at, the program's own name left out.
pub const SCRIPT_AMONG: usize = 4;

/// Whether an interpreter was started to run this file: its arguments name it as the script. `python app.py data.csv`
/// runs `app.py` and only reads `data.csv`. An option may have a value, so what follows one does not end the search.
/// The names are compared without their folders, because an argument may be relative to a folder nobody told us.
pub fn runs(program: &str, args: &[String], file: &str) -> bool {
    fn name(p: &str) -> &str {
        p.rsplit(['/', '\\']).next().unwrap_or(p)
    }
    if !is_interpreter(program) && !args.first().is_some_and(|a| is_interpreter(a)) {
        return false;
    }
    // The program is in the arguments: what follows it is what that works on.
    let program = match args.first() {
        Some(a) if is_interpreter(a) => a,
        _ => program,
    };
    if let Some(at) = args
        .iter()
        .skip(1)
        .take(SCRIPT_AMONG)
        .position(|a| is_code(name(program), a))
    {
        let shell = name(program).ends_with("sh");
        return shell && args.get(at + 2).is_some_and(|a| name(a) == name(file));
    }
    let mut option = false;
    for a in args.iter().skip(1).take(SCRIPT_AMONG) {
        if a.starts_with('-') {
            option = true;
        } else if name(a) == name(file) {
            return true;
        } else if !option {
            return false;
        } else {
            option = false;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_script_is_run_and_what_it_is_given_is_only_read() {
        let runs = |line: &str, file: &str| {
            let args: Vec<String> = line.split(' ').map(str::to_owned).collect();
            runs(&args[0], &args, file)
        };
        for line in [
            "/bin/sh /w/job.sh",
            "bash job.sh",
            "python3.12 -u ./job.sh",
            "node --require x.js ../w/job.sh",
            "sh -c ./job.sh",
            "bash -e job.sh",
            "perl -w job.sh",
        ] {
            assert!(runs(line, "/w/job.sh"), "{line}");
        }
        for line in [
            "python app.py job.sh",
            "git diff job.sh",
            "vim job.sh",
            "zsh",
            "sh -c ls",
            "sh -c ls job.sh",
            "perl -ne print /w/job.sh",
            "/usr/bin/perl5.34 -0777 -ne print /w/job.sh",
            "python3 -c pass job.sh",
            "node -e 1 job.sh",
            "node server.js",
        ] {
            assert!(!runs(line, "/w/job.sh"), "{line}");
        }
    }

    fn of(program: &str, args: &[&str]) -> Option<String> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        Agents::new(&["my-agent".into()])
            .of(program, &args)
            .map(str::to_owned)
    }

    #[test]
    fn an_agent_is_known_by_its_program_its_script_or_its_package() {
        let yes =
            |p: &str, a: &[&str], w: &str| assert_eq!(of(p, a).as_deref(), Some(w), "{p} {a:?}");
        yes("/usr/local/bin/claude", &["claude"], "Claude Code");
        yes(
            "/usr/bin/node",
            &["node", "/home/me/.bin/codex", "exec"],
            "Codex",
        );
        yes(
            "/usr/bin/node",
            &["node", "--no-warnings", "/x/bin/gemini"],
            "Gemini CLI",
        );
        yes(
            "/usr/bin/python3.12",
            &["python3", "-m", "crewai", "run"],
            "CrewAI",
        );
        yes(
            "/usr/bin/node",
            &["node", "/x/node_modules/@openai/codex/bin/start.js"],
            "Codex",
        );
        yes("/bin/bash", &["bash", "/srv/my-agent.py"], "my-agent");
        yes(r"C:\Users\me\AppData\codex.exe", &["codex"], "Codex");
    }

    #[test]
    fn a_program_that_only_names_an_agent_is_not_one() {
        for (p, a) in [
            ("/usr/bin/vim", ["vim", "codex"]),
            ("/bin/ls", ["ls", "claude"]),
            ("/usr/bin/git", ["git", "gemini"]),
        ] {
            assert_eq!(of(p, &a), None);
        }
        assert_eq!(of("/usr/bin/node", &["node", "server.js", "codex"]), None);
    }

    #[test]
    fn every_known_name_fits_the_linux_table() {
        assert!(KNOWN.iter().all(|k| k.0.len() < NAME_MAX));
        assert!(OWN_MACHINE.iter().all(|m| KNOWN.iter().any(|k| k.0 == *m)));
    }
}
