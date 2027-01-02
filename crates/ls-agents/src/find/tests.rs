use super::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ls-find-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    // macOS's own temporary folder is behind a link.
    d.canonicalize().unwrap()
}

fn what(exe: &str, args: &[&str]) -> Option<Agent> {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    agent_of(Path::new(exe), &args)
}

#[test]
fn processes_are_known_by_their_program() {
    for (exe, args, want) in [
        (
            "/opt/homebrew/bin/claude",
            &["claude"][..],
            Agent::ClaudeCode,
        ),
        (
            "/Users/a/.local/share/claude/versions/2.1.358",
            &["claude"],
            Agent::ClaudeCode,
        ),
        (
            "/usr/bin/node",
            &[
                "node",
                "--max-old-space-size=8192",
                "/usr/lib/node_modules/@google/gemini-cli/bundle/gemini.js",
            ],
            Agent::GeminiCli,
        ),
        (
            "/usr/bin/node",
            &["node", "/usr/local/bin/gemini"],
            Agent::GeminiCli,
        ),
        (
            "/usr/bin/node",
            &["node", "/x/node_modules/.bin/copilot", "-p", "hi"],
            Agent::Copilot,
        ),
        (
            "/x/node_modules/@openai/codex-linux-x64/vendor/bin/codex",
            &["codex", "exec"],
            Agent::Codex,
        ),
        (
            "/Users/a/.bun/bin/bun",
            &["bun", "run", "/x/node_modules/opencode-ai/bin/opencode"],
            Agent::OpenCode,
        ),
        (
            "/Applications/Cursor.app/Contents/MacOS/Cursor",
            &["Cursor"],
            Agent::Cursor,
        ),
        (
            "/Users/a/.local/share/cursor-agent/versions/2026.12.01/node",
            &["node", "index.js"],
            Agent::Cursor,
        ),
        (
            "/Applications/Kiro.app/Contents/MacOS/Electron",
            &[],
            Agent::Kiro,
        ),
        (
            "/usr/share/windsurf/windsurf",
            &["windsurf"],
            Agent::Windsurf,
        ),
        ("/Users/a/.local/bin/agy", &["agy"], Agent::Antigravity),
        (
            "/usr/share/antigravity/antigravity",
            &["antigravity"],
            Agent::Antigravity,
        ),
        (
            "/x/@cline/cli-linux-x64/bin/cline",
            &["cline"],
            Agent::Cline,
        ),
    ] {
        assert_eq!(what(exe, args), Some(want), "{exe} {args:?}");
    }
}

#[test]
fn a_mention_of_an_agent_is_not_an_agent() {
    for (exe, args) in [
        ("/usr/bin/vim", &["vim", "claude"][..]),
        ("/usr/bin/grep", &["grep", "codex", "/usr/local/bin/codex"]),
        (
            "/usr/bin/node",
            &["node", "server.js", "/node_modules/@openai/codex/x.js"],
        ),
        ("/usr/bin/node", &["node", "/home/a/gemini"]),
        ("/usr/bin/node", &["node"]),
        ("/usr/bin/python3", &["python3", "/usr/local/bin/claude"]),
        // The Claude chat app, and the parts of an Electron app.
        (
            "/Applications/Claude.app/Contents/MacOS/Claude",
            &["Claude"],
        ),
        ("/usr/share/cursor/cursor", &["cursor", "--type=renderer"]),
        (
            "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper.app/Contents/MacOS/Cursor Helper",
            &[],
        ),
    ] {
        assert_eq!(what(exe, args), None, "{exe} {args:?}");
    }
}

#[test]
fn an_agents_own_processes_count_once() {
    let p = |pid, parent, agent, started_at| Process {
        parent: Some(parent),
        agent,
        running: Running {
            pid,
            folder: None,
            started_at,
        },
    };
    let codex = Some(Agent::Codex);
    let out = group(
        [
            p(10, 1, codex, 5),
            p(11, 10, codex, 5),
            p(12, 11, None, 6),
            p(13, 12, codex, 7),
            // Codex that Claude Code started is an agent of its own.
            p(20, 1, Some(Agent::ClaudeCode), 1),
            p(21, 20, codex, 2),
            // Parents that point at each other.
            p(30, 31, None, 1),
            p(31, 30, None, 1),
            p(32, 31, Some(Agent::Kiro), 1),
        ]
        .into_iter(),
    );
    let pids = |a: Agent| out[a.id()].iter().map(|r| r.pid).collect::<Vec<_>>();
    assert_eq!(pids(Agent::Codex), [21, 10]);
    assert_eq!(pids(Agent::ClaudeCode), [20]);
    assert_eq!(pids(Agent::Kiro), [32]);
}

#[test]
fn installed_programs_apps_and_extensions() {
    let home = tmp("installed");
    let program = |p: &str, mode| {
        let f = home.join(p);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(&f, "").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(mode)).unwrap();
        f
    };
    let claude = program(".local/bin/claude", 0o755);
    let gemini = program(".nvm/versions/node/v24.1.0/bin/gemini", 0o755);
    let codex = program("on-path/codex", 0o755);
    program("on-path/opencode", 0o644);
    let cursor = home.join("Applications/Cursor.app");
    let cline = home.join(".vscode/extensions/saoudrizwan.claude-dev-3.80.0");
    fs::create_dir_all(&cursor).unwrap();
    fs::create_dir_all(&cline).unwrap();

    let mut places = Places::of(&home, home.join("on-path").as_os_str());
    // Only this test's own folders, not what the computer it runs on has.
    places.programs.retain(|p| p.starts_with(&home));
    places.apps.retain(|p| p.starts_with(&home));
    assert_eq!(places.find(Agent::ClaudeCode), Some(claude));
    assert_eq!(places.find(Agent::GeminiCli), Some(gemini));
    assert_eq!(places.find(Agent::Codex), Some(codex));
    assert_eq!(places.find(Agent::Cursor), Some(cursor));
    assert_eq!(places.find(Agent::Cline), Some(cline));
    assert_eq!(places.find(Agent::OpenCode), None, "not a program");
    assert_eq!(places.find(Agent::Kiro), None);
    fs::remove_dir_all(home).unwrap();
}

#[test]
#[ignore = "the process that the next test starts and looks for"]
fn wait_for_the_end_of_input() {
    let _ = std::io::stdin().read_line(&mut String::new());
}

#[test]
fn a_running_agent_is_found_with_its_folder() {
    let home = tmp("running");
    let exe = home.join("kiro-cli");
    fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
    let mut child = Command::new(&exe)
        .args([
            "--ignored",
            "--exact",
            "find::tests::wait_for_the_end_of_input",
        ])
        .current_dir(&home)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let mine = || {
        let found = agents(&home);
        let kiro = found.into_iter().find(|f| f.agent == Agent::Kiro)?;
        kiro.running.into_iter().find(|r| r.pid == child.id())
    };
    // Between the start and the program's own name there is a moment.
    let seen = (0..100).find_map(|_| {
        std::thread::sleep(std::time::Duration::from_millis(20));
        mine()
    });
    drop(child.stdin.take());
    child.wait().unwrap();
    let seen = seen.expect("found");
    assert_eq!(seen.folder.as_deref(), Some(home.as_path()));
    assert!(seen.started_at > 1_700_000_000);
    fs::remove_dir_all(home).unwrap();
}
