use super::*;
use serde_json::json;
use std::fs;
use std::sync::atomic::{AtomicU32, Ordering};

const KEYS: Secrets = Secrets { env: false };
const ALL_OF_IT: Secrets = Secrets { env: true };
const CLAUDE: Agent = Agent::ClaudeCode;
const CODEX: Agent = Agent::Codex;

/// A home folder of its own, deleted at the end.
struct Lab(PathBuf);

impl Lab {
    fn new() -> Lab {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("ls-sandbox-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("home/.claude")).unwrap();
        fs::create_dir_all(root.join("home/.codex")).unwrap();
        Lab(root)
    }

    fn with(a: Agent, text: &str) -> Lab {
        let lab = Lab::new();
        fs::write(lab.file(a), text).unwrap();
        lab
    }

    fn file(&self, a: Agent) -> PathBuf {
        self.0.join(match a {
            CLAUDE => "home/.claude/settings.json",
            _ => "home/.codex/config.toml",
        })
    }

    /// The notes about the user's own settings, without the one about this computer's programs.
    fn set(&self, a: Agent, secrets: Option<Secrets>) -> Report {
        let mut r = set(
            &Home::at(self.0.join("home")),
            a,
            secrets,
            &self.0.join("app"),
        );
        r.notes.retain(|n| *n != Note::SandboxTools);
        r
    }

    fn text(&self, a: Agent) -> String {
        fs::read_to_string(self.file(a)).unwrap()
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.text(CLAUDE)).unwrap()
    }

    fn toml(&self) -> toml::Table {
        toml::from_str(&self.text(CODEX)).unwrap()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn denies(v: &Value, rule: &str) -> bool {
    let list = v["permissions"]["deny"].as_array();
    list.is_some_and(|l| l.contains(&json!(rule)))
}

#[test]
fn the_agents_with_a_sandbox() {
    assert_eq!(agents().collect::<Vec<_>>(), [CLAUDE, CODEX]);
    let lab = Lab::new();
    assert_eq!(lab.set(Agent::Cursor, Some(KEYS)), Report::default());
}

#[test]
fn claude_code_gets_a_sandbox_that_refuses_only_secret_files() {
    let lab = Lab::new();
    let r = lab.set(CLAUDE, Some(KEYS));
    assert_eq!(
        (r.changed.len(), &r.notes[..], &r.failed[..]),
        (1, &[][..], &[][..])
    );
    let v = lab.json();
    assert_eq!(
        v["sandbox"],
        json!({"enabled": true, "autoAllowBashIfSandboxed": false, "network": {"allowedDomains": ["*"]}})
    );
    assert_eq!(
        v["permissions"]["ask"],
        json!(["Bash(dangerouslyDisableSandbox:true)"])
    );
    assert!(denies(&v, "Read(~/.ssh/**)"));
    assert!(denies(&v, "Read(~/.aws/credentials)"));
    assert!(denies(&v, "Read(~/.azure/accessTokens.json)"));
    // Often without a secret, and npm stops without it.
    assert!(!denies(&v, "Read(~/.npmrc)"));
    assert!(!lab.text(CLAUDE).contains(".env"));
    // Again: nothing to do.
    assert_eq!(lab.set(CLAUDE, Some(KEYS)), Report::default());
}

#[test]
fn env_files_are_a_choice_of_their_own() {
    let lab = Lab::new();
    lab.set(CLAUDE, Some(ALL_OF_IT));
    assert!(denies(&lab.json(), "Read(~/**/.env)"));
    assert!(denies(&lab.json(), "Read(~/**/.env.local)"));
    assert!(!lab.text(CLAUDE).contains("example"));
    lab.set(CLAUDE, Some(KEYS));
    assert!(!lab.text(CLAUDE).contains(".env"));
    assert!(denies(&lab.json(), "Read(~/.ssh/**)"));

    lab.set(CODEX, Some(ALL_OF_IT));
    let files = |t: toml::Table| t["permissions"]["locksmith"]["filesystem"].clone();
    let all = files(lab.toml());
    assert_eq!(all[":workspace_roots"]["**/.env"].as_str(), Some("deny"));
    lab.set(CODEX, Some(KEYS));
    assert!(files(lab.toml()).get(":workspace_roots").is_none());
    assert_eq!(files(lab.toml())["~/.ssh"].as_str(), Some("deny"));
}

#[test]
fn switched_off_the_settings_are_as_they_were() {
    let mine = r#"{
  // Mine.
  "model": "opus",
  "permissions": {
    "allow": ["Bash(ls:*)"],
    "deny": ["Read(~/.ssh/**)", "Read(~/private/**)"]
  },
  "sandbox": {
    "excludedCommands": ["docker *"]
  }
}
"#;
    let lab = Lab::with(CLAUDE, mine);
    lab.set(CLAUDE, Some(ALL_OF_IT));
    let on = lab.text(CLAUDE);
    assert!(
        on.contains("// Mine.") && on.contains("\"enabled\": true"),
        "{on}"
    );
    // The rule was there before, so it is not doubled, and not taken out either.
    assert_eq!(on.matches("Read(~/.ssh/**)").count(), 1);
    assert_eq!(lab.set(CLAUDE, None).changed.len(), 1);
    assert_eq!(lab.text(CLAUDE), mine);
    assert_eq!(lab.set(CLAUDE, None), Report::default());
    assert!(!lab.0.join("app/claude-code.json").exists());

    let mine = "# Mine.\nmodel = \"x\"\n\n[projects.\"/w\"]\ntrust_level = \"trusted\" # yes\n";
    let lab = Lab::with(CODEX, mine);
    lab.set(CODEX, Some(ALL_OF_IT));
    assert!(lab.text(CODEX).starts_with("# Mine.\nmodel = \"x\"\n"));
    let t = lab.toml();
    assert_eq!(t["default_permissions"].as_str(), Some("locksmith"));
    assert_eq!(t["projects"]["/w"]["trust_level"].as_str(), Some("trusted"));
    let profile = &t["permissions"]["locksmith"];
    assert_eq!(profile["extends"].as_str(), Some(":workspace"));
    assert_eq!(lab.set(CODEX, Some(ALL_OF_IT)), Report::default());
    lab.set(CODEX, None);
    assert_eq!(lab.text(CODEX), mine);
}

#[test]
fn never_on_means_never_written() {
    let lab = Lab::new();
    for a in agents() {
        assert_eq!(lab.set(a, None), Report::default());
        assert!(!lab.file(a).exists());
    }
    assert!(!lab.0.join("app").exists());
    // Nor is a file that is broken already any concern of ours.
    let lab = Lab::with(CODEX, "model = ");
    assert_eq!(lab.set(CODEX, None), Report::default());
}

#[test]
fn a_sandbox_of_the_user_is_never_loosened() {
    let mine = r#"{"sandbox": {"enabled": true, "network": {"allowedDomains": ["github.com"]}}}"#;
    let lab = Lab::with(CLAUDE, mine);
    assert_eq!(lab.set(CLAUDE, Some(KEYS)).notes, []);
    let v = lab.json();
    assert_eq!(
        v["sandbox"]["network"]["allowedDomains"],
        json!(["github.com"])
    );
    assert!(denies(&v, "Read(~/.ssh/**)"));
    lab.set(CLAUDE, None);
    assert_eq!(lab.json(), serde_json::from_str::<Value>(mine).unwrap());

    // Sites the user listed, before there was a sandbox.
    let lab = Lab::with(
        CLAUDE,
        r#"{"sandbox": {"network": {"allowedDomains": ["a.com"]}}}"#,
    );
    lab.set(CLAUDE, Some(KEYS));
    assert_eq!(
        lab.json()["sandbox"],
        json!({"enabled": true, "autoAllowBashIfSandboxed": false, "network": {"allowedDomains": ["a.com"]}})
    );
}

#[test]
fn who_wants_not_to_be_asked_is_not() {
    let mine = r#"{"sandbox": {"autoAllowBashIfSandboxed": true}}"#;
    let lab = Lab::with(CLAUDE, mine);
    lab.set(CLAUDE, Some(KEYS));
    assert_eq!(lab.json()["sandbox"]["autoAllowBashIfSandboxed"], true);
    assert_eq!(lab.json()["sandbox"]["enabled"], true);
    lab.set(CLAUDE, None);
    assert_eq!(lab.json(), serde_json::from_str::<Value>(mine).unwrap());
}

#[test]
fn a_tool_is_looked_for_on_the_path_too() {
    let lab = Lab::new();
    let bin = lab.0.join("bin");
    fs::create_dir_all(&bin).unwrap();
    fs::write(bin.join("made-up-tool"), "").unwrap();
    assert!(has_tools(&["made-up-tool"], Some(bin.into_os_string())));
    assert!(!has_tools(&["made-up-tool"], None));
    assert!(has_tools(&[], None));
}

/// Claude Code adds up the lists of sites of all its files, so "every site" would reach the project too.
#[test]
fn a_project_with_its_own_sandbox_keeps_its_sites() {
    let lab = Lab::new();
    lab.set(CLAUDE, Some(KEYS));
    assert_eq!(
        lab.json()["sandbox"]["network"]["allowedDomains"],
        json!(["*"])
    );
    for file in ["settings.json", "settings.local.json"] {
        let project = lab.0.join("acme");
        let own = project.join(".claude").join(file);
        fs::create_dir_all(own.parent().unwrap()).unwrap();
        fs::write(&own, r#"{"sandbox": {"enabled": true}}"#).unwrap();
        let known = json!({"projects": {project.to_str().unwrap(): {}, "/gone": {}}});
        fs::write(lab.0.join("home/.claude.json"), known.to_string()).unwrap();
        lab.set(CLAUDE, Some(KEYS));
        assert_eq!(
            lab.json()["sandbox"],
            json!({"enabled": true, "autoAllowBashIfSandboxed": false}),
            "{file}"
        );
        // Without it, back to not asking for each site.
        fs::remove_file(own).unwrap();
        lab.set(CLAUDE, Some(KEYS));
        assert_eq!(
            lab.json()["sandbox"]["network"]["allowedDomains"],
            json!(["*"])
        );
    }
}

#[test]
fn a_sandbox_the_user_switched_off_stays_off() {
    let lab = Lab::with(CLAUDE, r#"{"sandbox": {"enabled": false}}"#);
    assert_eq!(lab.set(CLAUDE, Some(KEYS)).notes, [Note::SandboxOff]);
    let v = lab.json();
    assert_eq!(v["sandbox"], json!({"enabled": false}));
    // Claude Code's own tools still obey the list.
    assert!(denies(&v, "Read(~/.ssh/**)"));

    // Also when it was ours first.
    let lab = Lab::new();
    lab.set(CLAUDE, Some(KEYS));
    let off = lab
        .text(CLAUDE)
        .replace("\"enabled\": true", "\"enabled\": false");
    fs::write(lab.file(CLAUDE), off).unwrap();
    assert_eq!(lab.set(CLAUDE, Some(KEYS)).notes, [Note::SandboxOff]);
    lab.set(CLAUDE, None);
    assert_eq!(lab.json(), json!({"sandbox": {"enabled": false}}));
}

#[test]
fn what_was_removed_comes_back() {
    let lab = Lab::new();
    lab.set(CLAUDE, Some(KEYS));
    fs::write(lab.file(CLAUDE), "{}").unwrap();
    assert_eq!(lab.set(CLAUDE, Some(KEYS)).changed.len(), 1);
    assert_eq!(lab.json()["sandbox"]["enabled"], true);
    lab.set(CLAUDE, None);
    assert_eq!(lab.json(), json!({}));
}

#[test]
fn a_codex_with_its_own_sandbox_settings_is_left_alone() {
    for mine in [
        "sandbox_mode = \"workspace-write\"\n",
        "[sandbox_workspace_write]\nnetwork_access = true\n",
        "default_permissions = \"work\"\n\n[permissions.work]\nextends = \":read-only\"\n",
    ] {
        let lab = Lab::with(CODEX, mine);
        let r = lab.set(CODEX, Some(KEYS));
        assert_eq!(r.notes, [Note::OtherSandbox], "{mine}");
        assert_eq!(lab.text(CODEX), mine);
    }
    // Also when it came after ours: Codex would use neither whole.
    let lab = Lab::new();
    lab.set(CODEX, Some(KEYS));
    let both = format!("sandbox_mode = \"read-only\"\n{}", lab.text(CODEX));
    fs::write(lab.file(CODEX), both).unwrap();
    assert_eq!(lab.set(CODEX, Some(KEYS)).notes, [Note::OtherSandbox]);
    assert_eq!(lab.text(CODEX), "sandbox_mode = \"read-only\"\n");
}

#[test]
fn what_the_user_adds_to_our_codex_profile_stays() {
    let lab = Lab::new();
    lab.set(CODEX, Some(KEYS));
    let more = format!(
        "{}\n[permissions.locksmith.network]\nenabled = true\n",
        lab.text(CODEX)
    );
    fs::write(lab.file(CODEX), more).unwrap();
    assert_eq!(lab.set(CODEX, Some(KEYS)), Report::default());
    lab.set(CODEX, Some(ALL_OF_IT));
    let t = lab.toml();
    assert_eq!(
        t["permissions"]["locksmith"]["network"]["enabled"].as_bool(),
        Some(true)
    );
}

#[test]
fn settings_we_cannot_read_are_left_alone_and_not_repeated() {
    for (a, bad) in [
        (CLAUDE, "{\"key\": sk-very-private"),
        (CLAUDE, r#"{"permissions": {"deny": "private"}}"#),
        (CLAUDE, r#"{"sandbox": "private"}"#),
        (CODEX, "key = sk-very-private"),
        (CODEX, "permissions = \"private\"\n"),
    ] {
        let lab = Lab::with(a, bad);
        let r = lab.set(a, Some(KEYS));
        assert_eq!(r.failed.len(), 1, "{bad}");
        assert!(!r.failed[0].why.contains("private"), "{}", r.failed[0].why);
        assert_eq!(lab.text(a), bad);
    }
    // Without our record nothing can be told apart, so nothing is touched.
    let lab = Lab::new();
    lab.set(CLAUDE, Some(KEYS));
    let before = lab.text(CLAUDE);
    fs::write(lab.0.join("app/claude-code.json"), "{").unwrap();
    assert_eq!(lab.set(CLAUDE, None).failed.len(), 1);
    assert_eq!(lab.text(CLAUDE), before);
}
