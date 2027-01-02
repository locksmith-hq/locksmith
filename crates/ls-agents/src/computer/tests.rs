use super::*;
use crate::agents::codex_hash;
use serde_json::json;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::fs::symlink;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

/// A home folder of its own, deleted at the end, with the two programs in a folder whose name
/// needs quoting. `smith` answers like the real one: Cline's reply says whether to go on.
struct Lab {
    root: PathBuf,
    home: Home,
    programs: Programs,
}

impl Lab {
    fn new() -> Lab {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("ls-agents-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let bin = root.join("Tom's App");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(root.join("home")).unwrap();
        for name in ["smith", "locksmith-mcp"] {
            script(
                &bin.join(name),
                "in=$(cat); case $in in *secret*) echo '{\"cancel\":true}';; *) printf '{\"cancel\":false}';; esac",
            );
        }
        Lab {
            home: Home::at(root.join("home")),
            programs: Programs::new(&bin.join("smith"), &bin.join("locksmith-mcp")).unwrap(),
            root,
        }
    }

    fn set_up(&self, a: Agent) -> Report {
        set_up(&self.home, a, &self.programs)
    }

    fn write(&self, path: &str, text: &str) -> PathBuf {
        let p = self.home.dir.join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, text).unwrap();
        p
    }

    fn text(&self, path: &str) -> String {
        fs::read_to_string(self.home.dir.join(path)).unwrap()
    }

    fn json(&self, path: &str) -> Value {
        serde_json::from_str(&self.text(path)).unwrap()
    }

    fn files(&self) -> Vec<PathBuf> {
        fn walk(d: &Path, out: &mut Vec<PathBuf>) {
            for e in fs::read_dir(d).unwrap().flatten() {
                if e.path().is_dir() {
                    walk(&e.path(), out);
                } else {
                    out.push(e.path());
                }
            }
        }
        let mut out = vec![];
        walk(&self.home.dir, &mut out);
        out.sort();
        out
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn script(path: &Path, body: &str) {
    fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn sh(command: &str, stdin: &str) -> (i32, String) {
    let mut c = Command::new("sh")
        .args(["-c", command])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // A command that ends without reading its input closes the pipe.
    let _ = c.stdin.take().unwrap().write_all(stdin.as_bytes());
    let out = c.wait_with_output().unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap().trim().to_owned(),
    )
}

#[test]
fn every_agent_gets_a_hook_and_a_server_once() {
    let lab = Lab::new();
    for a in ALL {
        let first = lab.set_up(a);
        assert_eq!(first.failed, [], "{a:?}");
        let want = if a == Agent::GeminiCli { 1 } else { 2 };
        // Gemini CLI keeps both in one file, written twice.
        let mut changed = first.changed.clone();
        changed.dedup();
        assert_eq!(changed.len(), want, "{a:?} {changed:?}");
        for e in a.events() {
            let hook = fs::read_to_string((a.spec().user.hooks)(&lab.home)).unwrap();
            assert!(
                hook.contains(&format!("smith hook {} {e}", a.id())),
                "{a:?}"
            );
        }
        let (file, _) = &(a.spec().user.mcp)(&lab.home)[0];
        let mcp = fs::read_to_string(file).unwrap();
        assert!(
            mcp.contains("locksmith-mcp") && mcp.contains(a.id()),
            "{a:?}"
        );
        assert_eq!(lab.set_up(a).changed, [] as [PathBuf; 0], "{a:?}");
    }
}

#[test]
fn removing_leaves_nothing_of_ours() {
    let lab = Lab::new();
    for a in ALL {
        lab.set_up(a);
        assert_eq!(remove(&lab.home, a).failed, []);
        assert_eq!(remove(&lab.home, a), Report::default(), "{a:?}");
    }
    for f in lab.files() {
        let t = fs::read_to_string(&f).unwrap();
        assert!(!t.contains("smith"), "{}: {t}", f.display());
    }
}

#[test]
fn what_others_wrote_stays_word_for_word() {
    let lab = Lab::new();
    let old = r#"{
  // my settings
  "zeta": 1,
  "alpha": {"b": 2, "a": 1.50},
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "other-tool check"}]}, // theirs
    ],
    "Stop": [{"hooks": [{"type": "command", "command": "say done"}]}]
  }
}
"#;
    let f = lab.write(".claude/settings.json", old);
    fs::set_permissions(&f, fs::Permissions::from_mode(0o640)).unwrap();
    lab.set_up(Agent::ClaudeCode);
    let new = lab.text(".claude/settings.json");
    for line in old.lines().filter(|l| {
        l.contains("theirs")
            || l.contains("my settings")
            || l.contains("alpha")
            || l.contains("Stop")
    }) {
        assert!(
            new.contains(line.trim_end_matches('}').trim_end()),
            "{line}\n{new}"
        );
    }
    assert!(new.find("zeta").unwrap() < new.find("alpha").unwrap());
    // Ours is a group of its own, after theirs.
    assert!(new.find("other-tool").unwrap() < new.find("smith hook").unwrap());
    assert_eq!(
        fs::metadata(&f).unwrap().permissions().mode() & 0o777,
        0o640
    );

    remove(&lab.home, Agent::ClaudeCode);
    let value = |t: &str| {
        let r = CstRootNode::parse(t, &ParseOptions::default()).unwrap();
        r.to_serde_value().unwrap()
    };
    assert_eq!(value(&lab.text(".claude/settings.json")), value(old));
}

#[test]
fn an_old_or_doubled_entry_becomes_one_current_entry() {
    let lab = Lab::new();
    lab.write(
        ".claude/settings.json",
        r#"{"hooks": {"PreToolUse": [
            {"hooks": [{"type": "command", "command": "smith hook claude-code PreToolUse"}]},
            {"hooks": [{"type": "command", "command": "'/old/'smith hook claude-code PreToolUse"},
                       {"type": "command", "command": "mine"}]}
        ]}}"#,
    );
    lab.set_up(Agent::ClaudeCode);
    let v = lab.json(".claude/settings.json");
    let groups = v["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(groups.len(), 3, "{v:#}");
    assert_eq!(
        groups[0]["hooks"],
        json!([{"type": "command", "command": "mine"}])
    );
    assert!(groups[1].to_string().contains("Tom"));
    assert_eq!(groups[2]["hooks"][0]["tool"], "locksmith_conversation");
}

#[test]
fn an_old_entry_is_replaced_where_it_is() {
    let lab = Lab::new();
    let theirs = json!({"hooks": [{"type": "command", "command": "mine"}]});
    let old =
        json!({"hooks": [{"type": "command", "command": "'/old/'smith hook codex PreToolUse"}]});
    lab.write(
        ".codex/hooks.json",
        &json!({"hooks": {"PreToolUse": [old, theirs]}}).to_string(),
    );
    lab.set_up(Agent::Codex);
    let v = lab.json(".codex/hooks.json");
    let groups = v["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(groups.len(), 2, "{v:#}");
    assert!(groups[0].to_string().contains("Tom"));
    // Codex keeps the user's approval of this one under its position.
    assert_eq!(groups[1], theirs);
}

#[test]
fn a_moved_settings_folder_is_used() {
    let lab = Lab::new();
    let root = lab.home.dir.clone();
    let home = Home::with(root.clone(), |name| match name {
        "CLINE_DIR" => Some("not/a/full/path".into()),
        _ => Some(root.join(name).into()),
    });
    for a in ALL {
        assert_eq!(set_up(&home, a, &lab.programs).failed, [], "{a:?}");
    }
    for path in [
        "CLAUDE_CONFIG_DIR/settings.json",
        "CLAUDE_CONFIG_DIR/.claude.json",
        "CODEX_HOME/hooks.json",
        "CODEX_HOME/config.toml",
        "GEMINI_CLI_HOME/.gemini/settings.json",
        "COPILOT_HOME/hooks/locksmith.json",
        "COPILOT_HOME/mcp-config.json",
        ".cline/hooks/PreToolUse",
        "XDG_CONFIG_HOME/opencode/opencode.json",
    ] {
        assert!(lab.text(path).contains("smith"), "{path}");
    }
    for path in [
        ".claude",
        ".claude.json",
        ".codex",
        ".gemini/settings.json",
        ".copilot",
    ] {
        assert!(!root.join(path).exists(), "{path}");
    }
}

#[test]
fn a_removed_hook_and_server_come_back() {
    let lab = Lab::new();
    lab.set_up(Agent::Cursor);
    assert!(has_hook(&lab.home, Agent::Cursor));
    lab.write(".cursor/hooks.json", r#"{"version": 1, "hooks": {}}"#);
    assert!(!has_hook(&lab.home, Agent::Cursor));
    fs::remove_file(lab.home.dir.join(".cursor/mcp.json")).unwrap();
    let r = lab.set_up(Agent::Cursor);
    assert_eq!(r.changed.len(), 2);
    assert_eq!(
        lab.json(".cursor/hooks.json")["hooks"]
            .as_object()
            .unwrap()
            .len(),
        Agent::Cursor.events().len()
    );
}

#[test]
fn a_broken_file_is_left_alone_and_never_quoted() {
    let lab = Lab::new();
    let broken = "{\"token\": \"sk-very-private\" \"x\": [";
    let f = lab.write(".gemini/settings.json", broken);
    let toml = lab.write(".codex/config.toml", "key = \"sk-very-private\nx");
    for (a, f, n) in [(Agent::GeminiCli, f, 2), (Agent::Codex, toml, 1)] {
        let before = fs::read_to_string(&f).unwrap();
        let r = set_up(&lab.home, a, &lab.programs);
        assert_eq!(r.failed.len(), n, "{r:?}");
        assert!(
            r.failed
                .iter()
                .all(|x| x.path == f && !x.why.contains("private"))
        );
        assert_eq!(fs::read_to_string(&f).unwrap(), before);
    }
    // The other shapes a file can have.
    for text in ["[]", r#"{"hooks": []}"#, r#"{"hooks": {"PreToolUse": {}}}"#] {
        lab.write(".claude/settings.json", text);
        assert_eq!(lab.set_up(Agent::ClaudeCode).failed.len(), 1, "{text}");
        assert_eq!(lab.text(".claude/settings.json"), text);
    }
}

#[test]
fn a_link_stays_a_link_and_a_dead_one_is_reported() {
    let lab = Lab::new();
    let dotfiles = lab.write("dotfiles/claude.json", "{}");
    fs::create_dir_all(lab.home.dir.join(".claude")).unwrap();
    let link = lab.home.dir.join(".claude/settings.json");
    symlink(&dotfiles, &link).unwrap();
    lab.set_up(Agent::ClaudeCode);
    assert!(link.symlink_metadata().unwrap().is_symlink());
    assert!(
        fs::read_to_string(&dotfiles)
            .unwrap()
            .contains("smith hook")
    );
    fs::remove_file(&dotfiles).unwrap();
    assert_eq!(lab.set_up(Agent::ClaudeCode).failed.len(), 1);
    assert!(!dotfiles.exists());
}

#[test]
fn the_hook_runs_smith_and_steps_aside_when_it_is_gone() {
    let lab = Lab::new();
    for a in [Agent::ClaudeCode, Agent::Cursor] {
        let command = lab.programs.hook(a, a.events()[0]);
        assert_eq!(sh(&command, "a secret").1, r#"{"cancel":true}"#);
    }
    fs::remove_dir_all(lab.root.join("Tom's App")).unwrap();
    let gone = |a: Agent| sh(&lab.programs.hook(a, a.events()[0]), "a secret");
    assert_eq!(gone(Agent::ClaudeCode), (0, String::new()));
    assert_eq!(gone(Agent::Cursor), (0, "{}".to_owned()));

    // More than a pipe holds: the write fails if nothing reads it, and OpenCode's plugin blocks
    // on that.
    for a in ALL {
        let mut c = Command::new("sh")
            .args(["-c", &lab.programs.hook(a, a.events()[0])])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let wrote = c.stdin.take().unwrap().write_all(&[b'x'; 1 << 20]);
        assert!(wrote.is_ok() && c.wait().unwrap().success(), "{a:?}");
    }
}

#[test]
fn a_cline_hook_that_was_there_still_answers() {
    let lab = Lab::new();
    let hook = (Agent::Cline.spec().user.hooks)(&lab.home);
    fs::create_dir_all(hook.parent().unwrap()).unwrap();
    let theirs = r#"in=$(cat); case $in in *theirs*) echo '{"cancel":true,"by":"them"}';; *) echo '{"cancel":false,"by":"them"}';; esac"#;
    script(&hook, theirs);
    let before = fs::read_to_string(&hook).unwrap();
    assert_eq!(lab.set_up(Agent::Cline).failed, []);
    assert!(!lab.set_up(Agent::Cline).changed.contains(&hook));

    let run = |input: &str| sh(&format!("'{}'", hook.display()), input).1;
    assert_eq!(run("a secret"), r#"{"cancel":true}"#);
    assert_eq!(run("theirs"), r#"{"cancel":true,"by":"them"}"#);
    assert_eq!(run("fine"), r#"{"cancel":false,"by":"them"}"#);

    remove(&lab.home, Agent::Cline);
    assert_eq!(fs::read_to_string(&hook).unwrap(), before);
    assert!(!with_suffix(&hook, ".before-locksmith").exists());
}

#[test]
fn a_cline_hook_in_front_of_ours_is_not_wrapped_again() {
    let lab = Lab::new();
    lab.set_up(Agent::Cline);
    let hook = (Agent::Cline.spec().user.hooks)(&lab.home);
    fs::rename(&hook, with_suffix(&hook, ".before-another-tool")).unwrap();
    script(&hook, "\"$0.before-another-tool\"");
    let r = lab.set_up(Agent::Cline);
    assert_eq!((r.changed, r.failed), (vec![], vec![]));
    // Two strangers' scripts: nothing is overwritten.
    fs::remove_file(with_suffix(&hook, ".before-another-tool")).unwrap();
    script(&with_suffix(&hook, ".before-locksmith"), "echo first");
    assert_eq!(lab.set_up(Agent::Cline).failed.len(), 1);
    assert!(fs::read_to_string(&hook).unwrap().contains("another-tool"));
}

#[test]
fn another_tools_file_or_server_with_our_name_is_kept() {
    let lab = Lab::new();
    lab.write(".kiro/hooks/locksmith.json", r#"{"mine": true}"#);
    let remote = r#"{"mcpServers": {"locksmith": {"url": "https://gateway.example/mcp"}}}"#;
    lab.write(".kiro/settings/mcp.json", remote);
    let r = lab.set_up(Agent::Kiro);
    assert_eq!((r.changed.len(), r.failed.len()), (0, 1));
    assert_eq!(r.notes, [Note::OtherServer]);
    lab.write(
        ".codex/config.toml",
        "[mcp_servers.locksmith]\nurl = \"https://x/mcp\"\n",
    );
    assert!(lab.set_up(Agent::Codex).notes.contains(&Note::OtherServer));
    for a in [Agent::Kiro, Agent::Codex] {
        remove(&lab.home, a);
    }
    assert_eq!(lab.text(".kiro/settings/mcp.json"), remote);
    assert!(lab.text(".codex/config.toml").contains("https://x/mcp"));
    assert_eq!(lab.text(".kiro/hooks/locksmith.json"), r#"{"mine": true}"#);
}

#[test]
fn our_server_is_updated_and_keeps_what_the_user_set() {
    let lab = Lab::new();
    lab.write(
        ".cursor/mcp.json",
        r#"{"mcpServers": {"locksmith": {"command": "locksmith-mcp", "disabled": true}}}"#,
    );
    lab.set_up(Agent::Cursor);
    let e = &lab.json(".cursor/mcp.json")["mcpServers"]["locksmith"];
    assert_eq!(e["disabled"], true);
    assert_eq!(e["args"], json!(["--agent", "cursor"]));
    assert!(e["command"].as_str().unwrap().starts_with('/'));

    lab.write(
        ".codex/config.toml",
        "# mine\n[mcp_servers.locksmith]\ncommand = \"/old/locksmith-mcp\"\nenabled = false # off\n",
    );
    lab.set_up(Agent::Codex);
    let t = lab.text(".codex/config.toml");
    assert!(t.starts_with("# mine\n") && t.contains("enabled = false # off"));
    assert!(t.contains("--agent") && !t.contains("/old/"));
}

#[test]
fn opencode_and_vs_code_files() {
    let lab = Lab::new();
    lab.write(".config/opencode/opencode.jsonc", "{\n  // mine\n}\n");
    lab.set_up(Agent::OpenCode);
    let t = lab.text(".config/opencode/opencode.jsonc");
    assert!(t.contains("// mine") && t.contains("\"servers\""), "{t}");
    assert!(!lab.home.dir.join(".config/opencode/opencode.json").exists());

    let code = lab.home.dir.join(if cfg!(target_os = "macos") {
        "Library/Application Support/Code/User"
    } else {
        ".config/Code/User"
    });
    fs::create_dir_all(&code).unwrap();
    lab.set_up(Agent::Copilot);
    let t = fs::read_to_string(code.join("mcp.json")).unwrap();
    let v: Value = serde_json::from_str(&t).unwrap();
    assert_eq!(v["servers"]["locksmith"]["type"], "stdio");
    assert_eq!(
        lab.json(".copilot/mcp-config.json")["mcpServers"]["locksmith"]["tools"],
        json!(["*"])
    );
}

#[test]
fn claude_codes_own_lock_is_respected() {
    let lab = Lab::new();
    let f = lab.write(".claude.json", "{}");
    let lock = with_suffix(&f, ".lock");
    fs::create_dir(&lock).unwrap();
    let r = lab.set_up(Agent::ClaudeCode);
    assert_eq!(r.failed.len(), 1);
    assert_eq!(lab.text(".claude.json"), "{}");
    assert!(lock.exists());
    // One left behind by a program that died.
    let old = std::time::SystemTime::now() - Duration::from_secs(60);
    fs::File::open(&lock).unwrap().set_modified(old).unwrap();
    assert_eq!(lab.set_up(Agent::ClaudeCode).failed, []);
    assert!(!lock.exists());
    assert_eq!(
        lab.json(".claude.json")["mcpServers"]["locksmith"]["type"],
        "stdio"
    );
}

#[test]
fn hooks_that_are_switched_off_are_reported() {
    let lab = Lab::new();
    for (a, path, text) in [
        (
            Agent::ClaudeCode,
            ".claude/settings.json",
            r#"{"disableAllHooks": true}"#,
        ),
        (
            Agent::Copilot,
            ".copilot/settings.json",
            r#"{"disableAllHooks": true}"#,
        ),
        (
            Agent::GeminiCli,
            ".gemini/settings.json",
            r#"{"hooksConfig": {"enabled": false}}"#,
        ),
        (
            Agent::GeminiCli,
            ".gemini/settings.json",
            r#"{"hooksConfig": {"disabled": ["locksmith"]}}"#,
        ),
        (
            Agent::Codex,
            ".codex/config.toml",
            "[features]\nhooks = false\n",
        ),
        (
            Agent::Antigravity,
            ".gemini/config/hooks.json",
            r#"{"locksmith": {"enabled": false}}"#,
        ),
    ] {
        lab.write(path, text);
        assert_eq!(lab.set_up(a).notes, [Note::HooksOff], "{a:?}");
    }
    assert_eq!(lab.set_up(Agent::Cursor).notes, []);
}

#[test]
fn codex_asks_for_a_review_until_the_user_approved_this_very_hook() {
    // The hashes Codex 0.180 gives these two hooks (`hooks/list` of its app server).
    let group = |event: &str| {
        let c = format!(
            "[ -x '/opt/Locksmith/'smith ] || {{ exit 0; }}; '/opt/Locksmith/'smith hook codex {event}"
        );
        (Agent::Codex.spec().hooks.entry)(event, &c)
    };
    assert_eq!(
        codex_hash("pre_tool_use", &group("PreToolUse")),
        "sha256:6f625f73a9de78d92f10dd3f6e8aeb8de4cc2537444ebd1e976b6f1361de789a"
    );
    assert_eq!(
        codex_hash("user_prompt_submit", &group("UserPromptSubmit")),
        "sha256:aee2db758d6e65882e7f14486a505c664e8c2b1db3a5ac623fba6e15179fe9f9"
    );

    let lab = Lab::new();
    lab.write(
        ".codex/hooks.json",
        r#"{"hooks": {"PreToolUse": [{"hooks": []}]}}"#,
    );
    assert_eq!(lab.set_up(Agent::Codex).notes, [Note::ReviewInAgent]);
    let hooks = lab.json(".codex/hooks.json");
    let file = (Agent::Codex.spec().user.hooks)(&lab.home);
    let mut config = lab.text(".codex/config.toml");
    for (event, snake, at) in [
        ("PreToolUse", "pre_tool_use", 1),
        ("UserPromptSubmit", "user_prompt_submit", 0),
    ] {
        let hash = codex_hash(snake, &hooks["hooks"][event][at]);
        config += &format!(
            "\n[hooks.state.\"{}:{snake}:{at}:0\"]\ntrusted_hash = \"{hash}\"\n",
            file.display()
        );
    }
    lab.write(".codex/config.toml", &config);
    assert_eq!(lab.set_up(Agent::Codex).notes, []);
    lab.write(".codex/config.toml", &config.replace("sha256:", "sha256:0"));
    assert_eq!(lab.set_up(Agent::Codex).notes, [Note::ReviewInAgent]);
}

#[test]
fn programs_must_be_full_paths_that_last() {
    let lab = Lab::new();
    let bin = lab.root.join("Tom's App");
    let mcp = bin.join("locksmith-mcp");
    let refused = |smith: &Path| Programs::new(smith, &mcp).unwrap_err();
    assert!(refused(Path::new("smith")).contains("full path"));
    assert!(refused(&mcp).contains("full path of smith"));
    assert!(refused(&lab.root.join("smith")).contains("does not exist"));
    for place in ["AppTranslocation/x", ".mount_Lock"] {
        let d = lab.root.join(place);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("smith"), "").unwrap();
        assert!(refused(&d.join("smith")).contains("temporary"));
    }
}

#[test]
fn a_folder_we_cannot_write_to_is_reported() {
    let lab = Lab::new();
    // A file where the folder should be: also refused to root, unlike a permission.
    lab.write(".cursor", "");
    let r = lab.set_up(Agent::Cursor);
    assert_eq!((r.changed.len(), r.failed.len()), (0, 2));
}

#[test]
fn a_file_written_meanwhile_is_read_again() {
    let lab = Lab::new();
    let f = lab.write("x.json", "one");
    let mut turn = 0;
    let changed = edit(&f, 0o600, |old| {
        turn += 1;
        if turn == 1 {
            fs::write(&f, "two").unwrap();
        }
        Ok(format!("{old}!"))
    });
    assert_eq!(changed, Ok(true));
    assert_eq!(lab.text("x.json"), "two!");
    let always = edit(&f, 0o600, |old| {
        fs::write(&f, format!("{old}?")).unwrap();
        Ok("ours".into())
    });
    assert!(always.is_err());
    assert_eq!(lab.files().len(), 1, "no temporary file stays");
}
