use super::*;
use std::path::{Path, PathBuf};

/// Hooks object for the JSON agents (Claude Code, Cursor, Gemini CLI, Copilot, Windsurf). Cline
/// uses `cline_script` and Codex TOML, so they get an empty object.
fn hooks_json(a: Agent) -> Value {
    if a == Agent::Kiro {
        return serde_json::from_str(&merge_hooks(a, None).unwrap()).unwrap();
    }
    if matches!(a, Agent::Cline | Agent::Codex | Agent::OpenCode) {
        return json!({});
    }
    let spec = &a.spec().hooks;
    let hooks: serde_json::Map<String, Value> = a
        .events()
        .iter()
        .map(|e| (e.to_string(), json!([(spec.entry)(e, &wrapper(a, e))])))
        .collect();
    if spec.versioned {
        json!({"version": 1, "hooks": hooks})
    } else if spec.bare {
        Value::Object(hooks)
    } else {
        json!({spec.under: hooks})
    }
}

fn tmp(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("agents-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn hub_url_rules() {
    assert_eq!(
        hub_mcp_url("https://hub.example/").unwrap(),
        "https://hub.example/mcp"
    );
    assert_eq!(
        hub_mcp_url("http://127.0.0.1:8080").unwrap(),
        "http://127.0.0.1:8080/mcp"
    );
    assert_eq!(
        hub_mcp_url("http://[::1]:8080").unwrap(),
        "http://[::1]:8080/mcp"
    );
    for bad in [
        "http://hub.example",
        "hub.example",
        "https://",
        "https://h/x?t=1",
        "https://user:token@hub.example",
        "https://user@hub.example/x",
        "ftp://h",
    ] {
        assert!(hub_mcp_url(bad).is_err(), "{bad}");
    }
}

#[test]
fn hub_entry_is_idempotent_secret_free_and_agent_gated() {
    let url = "https://hub.example/mcp";
    for a in [Agent::ClaudeCode, Agent::Codex] {
        let base = merge_mcp(a, None).unwrap();
        let once = merge_hub_mcp(a, Some(&base), url).unwrap();
        assert!(has_hub_entry(a, &once));
        assert!(once.contains(url) && once.contains(HUB_CLIENT_ID));
        assert!(once.contains("locksmith-mcp") && !once.to_lowercase().contains("secret"));
        assert_eq!(
            merge_hub_mcp(a, Some(&once), url).unwrap(),
            once,
            "second run"
        );
        // the stdio entry survives
        assert!(once.contains("locksmith-mcp"));
    }
    assert_eq!(merge_hub_mcp(Agent::Cursor, None, url).unwrap(), "");
    assert!(merge_hub_mcp(Agent::ClaudeCode, Some("{oops"), url).is_err());
    // a hand-written entry is kept
    let mine = r#"{"mcpServers":{"locksmith-hub":{"url":"x"}}}"#;
    assert_eq!(
        merge_hub_mcp(Agent::ClaudeCode, Some(mine), url).unwrap(),
        mine
    );
}

#[test]
fn merge_is_idempotent_and_preserves() {
    let user_json = r#"{"model":"x","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"mine"}]}],"Stop":[]}}"#;
    let user_toml = "# keep me\nmodel = \"o3\"\n\n[[hooks.PreToolUse]]\nmatcher = \"x\"\n\n[[hooks.PreToolUse.hooks]]\ntype = \"command\"\ncommand = \"mine\"\n";
    for a in ALL {
        if matches!(a, Agent::Cline | Agent::OpenCode | Agent::Kiro) {
            continue; // a script or a list: see `cline_hook_script`, `opencode_and_kiro_hooks`
        }
        let sets = user_json.replace("\"hooks\":{", "\"locksmith\":{");
        let seed = match a {
            Agent::Codex => user_toml,
            Agent::Antigravity => &sets,
            _ => user_json,
        };
        for start in [None, Some(seed)] {
            let once = merge_hooks(a, start).unwrap();
            assert_eq!(
                merge_hooks(a, Some(&once)).unwrap(),
                once,
                "{a:?} idempotent"
            );
            for e in a.events() {
                assert_eq!(once.matches(&marker(a, e)).count(), 1, "{a:?} {e} once");
            }
            if start.is_some() {
                assert!(once.contains("mine"), "{a:?} keeps the user's hook");
            }
        }
    }
    let c = merge_hooks(Agent::ClaudeCode, Some(user_json)).unwrap();
    assert!(c.contains("\"model\"") && c.contains("\"Stop\""));
    assert!(
        merge_hooks(Agent::Codex, Some(user_toml))
            .unwrap()
            .starts_with("# keep me")
    );
    assert!(merge_hooks(Agent::ClaudeCode, Some("{oops")).is_err());
    assert!(merge_hooks(Agent::Codex, Some("= =")).is_err());
}

#[test]
fn an_older_claude_code_hook_is_brought_up_to_date() {
    let new = merge_hooks(Agent::ClaudeCode, None).unwrap();
    assert!(new.contains("mcp__") && new.contains("\"onFailure\": \"block\""));
    let mut old: Value = serde_json::from_str(&new).unwrap();
    old["hooks"]["PreToolUse"].as_array_mut().unwrap().pop();
    for e in ["PreToolUse", "UserPromptSubmit"] {
        old["hooks"][e][0] = (Agent::ClaudeCode.spec().hooks.older.unwrap())(&old["hooks"][e][0]);
    }
    let old = old.to_string();
    assert!(!old.contains("mcp__") && !old.contains("onFailure"));
    assert_eq!(merge_hooks(Agent::ClaudeCode, Some(&old)).unwrap(), new);
    // One the user changed stays theirs.
    let theirs = old.replace("\"timeout\":10", "\"timeout\":30");
    assert_ne!(theirs, old);
    let kept: Value =
        serde_json::from_str(&merge_hooks(Agent::ClaudeCode, Some(&theirs)).unwrap()).unwrap();
    let theirs: Value = serde_json::from_str(&theirs).unwrap();
    assert_eq!(
        kept["hooks"]["PreToolUse"][0],
        theirs["hooks"]["PreToolUse"][0]
    );
}

#[test]
fn new_agents_hook_shapes() {
    let g = hooks_json(Agent::GeminiCli);
    let cmd = &g["hooks"]["BeforeTool"][0]["hooks"][0];
    assert_eq!(cmd["type"], "command");
    assert_eq!(
        cmd["timeout"], 10000,
        "Gemini CLI timeouts are milliseconds"
    );
    assert!(g["hooks"]["BeforeAgent"].is_array());
    let c = hooks_json(Agent::Copilot);
    assert_eq!(c["version"], 1);
    assert!(
        c["hooks"]["preToolUse"][0]["bash"]
            .as_str()
            .unwrap()
            .contains("smith hook copilot preToolUse")
    );
    // Devin's hooks.v1.json is the hooks object itself, with no `hooks` key.
    let w = hooks_json(Agent::Windsurf);
    assert!(w.get("hooks").is_none());
    for e in ["PreToolUse", "UserPromptSubmit"] {
        let cmd = w[e][0]["hooks"][0]["command"].as_str().unwrap();
        assert!(cmd.contains(&format!("smith hook windsurf {e}")));
        assert_eq!(w[e][0]["hooks"][0]["timeout"], 10);
    }
    assert_eq!(hooks_json(Agent::Cline), json!({}));
}

#[test]
fn fail_closed_wrappers_deny_in_the_agents_shape() {
    for a in [Agent::GeminiCli, Agent::Copilot, Agent::Windsurf] {
        for e in a.events() {
            let w = wrapper(a, e);
            assert!(w.contains("exit 2") && w.contains(MISSING), "{a:?} {e}");
            assert!(w.ends_with(&marker(a, e)));
        }
    }
    let w = wrapper(Agent::Cline, "PreToolUse");
    assert!(w.contains("\"cancel\":true") && w.contains(MISSING));
    assert!(
        w.contains("exit 0"),
        "Cline reads the JSON reply, not the exit code"
    );
    // Run for real with no `smith` on PATH: the command must deny, not allow.
    for a in [Agent::GeminiCli, Agent::Windsurf, Agent::Cline] {
        let e = a.events()[0];
        let out = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(wrapper(a, e))
            .env("PATH", "/nonexistent")
            .output()
            .unwrap();
        let shown = String::from_utf8_lossy(&out.stdout).to_string()
            + &String::from_utf8_lossy(&out.stderr);
        assert!(shown.contains(MISSING), "{a:?}: {shown}");
        if a == Agent::Cline {
            assert!(out.status.success());
        } else {
            assert_eq!(out.status.code(), Some(2), "{a:?}");
        }
    }
}

/// Its file holds sets of hooks by name. Only an answer with exit code 0 refuses, so that is what it gets without `smith`.
#[test]
fn antigravity_hooks() {
    let v = hooks_json(Agent::Antigravity);
    let tool = &v["locksmith"]["PreToolUse"][0];
    assert_eq!(tool["matcher"], "");
    assert_eq!(tool["hooks"][0]["timeout"], 10);
    assert!(v["locksmith"]["PreInvocation"][0].get("hooks").is_none());
    let theirs = r#"{"mine":{"PreToolUse":[{"matcher":"run_command","hooks":[{"type":"command","command":"x"}]}]}}"#;
    let both: Value =
        serde_json::from_str(&merge_hooks(Agent::Antigravity, Some(theirs)).unwrap()).unwrap();
    assert_eq!(
        both["mine"],
        serde_json::from_str::<Value>(theirs).unwrap()["mine"]
    );
    assert_eq!(both["locksmith"], v["locksmith"]);

    let without_smith = |e| {
        let mut c = std::process::Command::new("/bin/sh");
        let out = c
            .args(["-c", &wrapper(Agent::Antigravity, e)])
            .env("PATH", "/nonexistent")
            .output()
            .unwrap();
        assert!(out.status.success(), "another exit code lets the tool run");
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let tool = without_smith("PreToolUse");
    assert_eq!(tool, json!({"decision": "deny", "reason": MISSING}));
    let prompt = without_smith("PreInvocation");
    assert_eq!(prompt["terminationBehavior"], "terminate");
    assert_eq!(
        prompt["injectSteps"][0]["errorMessage"]["userMessage"],
        MISSING
    );
}

#[test]
fn opencode_and_kiro_hooks() {
    // OpenCode: a plugin file, ours kept, someone else's never overwritten.
    let once = merge_hooks(Agent::OpenCode, None).unwrap();
    assert_eq!(merge_hooks(Agent::OpenCode, Some(&once)).unwrap(), once);
    assert_eq!(
        once.matches("smith hook opencode tool.execute.before")
            .count(),
        1
    );
    assert!(once.contains("tool.execute.before") && once.contains("throw new Error"));
    assert!(
        once.contains("Locksmith hook unavailable"),
        "fails closed without smith"
    );
    assert!(merge_hooks(Agent::OpenCode, Some("export const X = 1;")).is_err());
    // Kiro: a versioned list; the user's hooks stay, ours is added once.
    let user = r#"{"version":"v1","hooks":[{"name":"mine","trigger":"PostToolUse","action":{"type":"command","command":"echo"}}],"extra":1}"#;
    for start in [None, Some(user)] {
        let once = merge_hooks(Agent::Kiro, start).unwrap();
        assert_eq!(merge_hooks(Agent::Kiro, Some(&once)).unwrap(), once);
        assert_eq!(once.matches("smith hook kiro PreToolUse").count(), 1);
        let v: Value = serde_json::from_str(&once).unwrap();
        assert_eq!(v["version"], "v1");
        assert_eq!(
            v["hooks"].as_array().unwrap().len(),
            if start.is_some() { 2 } else { 1 }
        );
        if start.is_some() {
            assert!(once.contains("mine") && v["extra"] == 1);
        }
    }
    assert!(merge_hooks(Agent::Kiro, Some("{oops")).is_err());
    assert!(merge_hooks(Agent::Kiro, Some(r#"{"hooks":{}}"#)).is_err());
    assert_eq!(hooks_json(Agent::OpenCode), json!({}));
    // MCP: OpenCode under mcp.servers, Kiro under mcpServers; settings kept; idempotent.
    for (a, seed) in [
        (
            Agent::OpenCode,
            r#"{"theme":"x","mcp":{"servers":{"other":{"type":"local","command":["a"]}}}}"#,
        ),
        (
            Agent::Kiro,
            r#"{"theme":"x","mcpServers":{"other":{"command":"a"}}}"#,
        ),
    ] {
        for start in [None, Some(seed)] {
            let once = merge_mcp(a, start).unwrap();
            assert_eq!(merge_mcp(a, Some(&once)).unwrap(), once, "{a:?}");
            let v: Value = serde_json::from_str(&once).unwrap();
            let servers = if a == Agent::OpenCode {
                &v["mcp"]["servers"]
            } else {
                &v["mcpServers"]
            };
            assert!(servers.get("locksmith").is_some());
            if start.is_some() {
                assert!(servers.get("other").is_some() && v["theme"] == "x");
            }
        }
        assert!(merge_mcp(a, Some("{oops")).is_err());
    }
    assert!(merge_mcp(Agent::OpenCode, None).unwrap().contains(
        "\"command\": [
"
    ));
    assert!(merge_mcp(Agent::OpenCode, Some(r#"{"mcp":[]}"#)).is_err());
}

#[test]
fn opencode_and_kiro_paths_detection_and_gating() {
    let d = tmp("p7");
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    assert_eq!(mcp_path(Agent::OpenCode, &d), Some(d.join("opencode.json")));
    std::fs::write(d.join("opencode.jsonc"), "{}").unwrap();
    assert_eq!(
        mcp_path(Agent::OpenCode, &d),
        Some(d.join("opencode.jsonc"))
    );
    assert_eq!(
        mcp_path(Agent::Kiro, &d),
        Some(d.join(".kiro/settings/mcp.json"))
    );
    assert!(detect(&d).contains(&Agent::OpenCode) && !detect(&d).contains(&Agent::Kiro));
    std::fs::create_dir_all(d.join(".kiro")).unwrap();
    assert!(detect(&d).contains(&Agent::Kiro));
    assert!(!Agent::OpenCode.remote_mcp() && !Agent::Kiro.remote_mcp());
    assert_eq!(
        config_path(Agent::OpenCode, &d),
        d.join(".opencode/plugins/locksmith.js")
    );
    assert_eq!(
        config_path(Agent::Kiro, &d),
        d.join(".kiro/hooks/locksmith.json")
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn cline_hook_script() {
    let once = merge_hooks(Agent::Cline, None).unwrap();
    assert!(once.starts_with("#!/bin/sh\n"));
    assert_eq!(once.matches("smith hook cline PreToolUse").count(), 1);
    assert_eq!(merge_hooks(Agent::Cline, Some(&once)).unwrap(), once);
    assert_eq!(merge_hooks(Agent::Cline, Some("  \n")).unwrap(), once);
    // Someone else's hook is never overwritten.
    assert!(merge_hooks(Agent::Cline, Some("#!/bin/sh\necho mine\n")).is_err());
}

#[test]
fn gemini_and_copilot_keep_other_settings() {
    let g = r#"{"theme":"dark","mcpServers":{"other":{"command":"x"}},"hooks":{"BeforeTool":[{"matcher":"x","hooks":[{"type":"command","command":"mine"}]}]}}"#;
    let h = merge_hooks(Agent::GeminiCli, Some(g)).unwrap();
    let both = merge_mcp(Agent::GeminiCli, Some(&h)).unwrap();
    let v: Value = serde_json::from_str(&both).unwrap();
    assert_eq!(v["theme"], "dark");
    assert!(v["mcpServers"]["other"].is_object() && v["mcpServers"]["locksmith"].is_object());
    assert_eq!(v["hooks"]["BeforeTool"].as_array().unwrap().len(), 2);
    assert_eq!(merge_mcp(Agent::GeminiCli, Some(&both)).unwrap(), both);

    let m = merge_mcp(
        Agent::Copilot,
        Some(r#"{"servers":{"other":{"command":"x"}},"inputs":[]}"#),
    )
    .unwrap();
    let v: Value = serde_json::from_str(&m).unwrap();
    assert_eq!(v["servers"]["locksmith"]["type"], "stdio");
    assert!(v["servers"]["other"].is_object() && v["inputs"].is_array());
    assert!(v.get("mcpServers").is_none(), "VS Code uses `servers`");
}

#[test]
fn invalid_input_is_an_error_for_new_agents() {
    for a in [Agent::GeminiCli, Agent::Copilot, Agent::Windsurf] {
        assert!(merge_hooks(a, Some("{oops")).is_err(), "{a:?}");
        assert!(merge_mcp(a, Some("{oops")).is_err(), "{a:?}");
        assert!(merge_hooks(a, Some("[]")).is_err(), "{a:?} not an object");
        let bad = if a == Agent::Windsurf {
            r#"{"PreToolUse":{}}"#
        } else {
            r#"{"hooks":[]}"#
        };
        assert!(merge_hooks(a, Some(bad)).is_err(), "{a:?}");
    }
    assert!(merge_mcp(Agent::Copilot, Some(r#"{"servers":[]}"#)).is_err());
    assert!(merge_mcp(Agent::GeminiCli, Some(r#"{"mcpServers":1}"#)).is_err());
}

#[test]
fn protection_labels_and_paths() {
    for a in ALL {
        let want = if matches!(a, Agent::Kiro | Agent::Windsurf) {
            Protection::Unknown
        } else {
            Protection::Prevention
        };
        assert_eq!(a.protection(), want, "{a:?} has a hook");
    }
    assert!(
        Protection::Unknown
            .label()
            .starts_with("unknown, not protected")
    );
    assert!(user_level_hint(Agent::OpenCode).is_some() && user_level_hint(Agent::Kiro).is_some());
    assert!(Protection::None.label().contains("no preventing hook"));
    let repo = Path::new("/r");
    assert_eq!(
        mcp_path(Agent::Windsurf, repo),
        Some(repo.join(".devin/mcp_config.json"))
    );
    assert_eq!(mcp_path(Agent::Cline, repo), None);
    assert!(mcp_user_hint(Agent::Cline).is_some());
    assert_eq!(
        mcp_path(Agent::GeminiCli, repo),
        Some(config_path(Agent::GeminiCli, repo))
    );
    let ids: std::collections::HashSet<_> = ALL.iter().map(|a| a.id()).collect();
    assert_eq!(ids.len(), ALL.len());
}

#[test]
fn detect_new_agents() {
    let repo = tmp("detect-new");
    for (marker, agent) in [
        (".gemini", Agent::GeminiCli),
        (".github/hooks", Agent::Copilot),
        (".windsurf", Agent::Windsurf),
        (".clinerules", Agent::Cline),
        (".agent", Agent::Antigravity),
    ] {
        let r = repo.join(marker.replace('/', "-"));
        std::fs::create_dir_all(r.join(marker)).unwrap();
        assert_eq!(detect(&r), vec![agent]);
    }
    let r = repo.join("agy");
    std::fs::create_dir_all(r.join(".agents")).unwrap();
    std::fs::write(r.join(".agents/hooks.json"), "{}").unwrap();
    assert_eq!(detect(&r), vec![Agent::Antigravity]);
    // Skills for any agent are there too.
    let r = repo.join("skills");
    std::fs::create_dir_all(r.join(".agents/skills")).unwrap();
    assert_eq!(detect(&r), vec![]);
    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn detect_and_installed() {
    let repo = tmp("detect");
    assert!(detect(&repo).is_empty());
    std::fs::create_dir_all(repo.join(".claude")).unwrap();
    std::fs::write(repo.join("AGENTS.md"), "x").unwrap();
    assert_eq!(detect(&repo), vec![Agent::ClaudeCode, Agent::Codex]);
    assert!(!installed(Agent::ClaudeCode, &repo));
    let p = config_path(Agent::ClaudeCode, &repo);
    std::fs::write(&p, merge_hooks(Agent::ClaudeCode, None).unwrap()).unwrap();
    assert!(installed(Agent::ClaudeCode, &repo));
    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn mcp_merge_is_idempotent_and_preserves() {
    let user_json = r#"{"mcpServers":{"other":{"command":"x"}},"keep":1}"#;
    for a in ALL {
        let seed = if a == Agent::Codex {
            "# keep me\n[mcp_servers.other]\ncommand = \"x\"\n"
        } else {
            user_json
        };
        for start in [None, Some(seed)] {
            let once = merge_mcp(a, start).unwrap();
            assert_eq!(merge_mcp(a, Some(&once)).unwrap(), once, "{a:?} idempotent");
            assert_eq!(once.matches("locksmith-mcp").count(), 1, "{a:?} once");
            if start.is_some() {
                assert!(once.contains("other") && !once.contains("\"other\":{}"));
            }
        }
    }
    assert!(merge_mcp(Agent::ClaudeCode, Some("{oops")).is_err());
    assert!(merge_mcp(Agent::Codex, Some("= =")).is_err());
}

fn check(path: &str, want: String) {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../integrations")
        .join(path);
    if std::env::var_os("UPDATE_INTEGRATIONS").is_some() {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, &want).unwrap();
    }
    let got = std::fs::read_to_string(&p).unwrap_or_default();
    assert_eq!(got, want, "{path} drifted; run with UPDATE_INTEGRATIONS=1");
}

/// `integrations/` files are generated from this module.
#[test]
fn integrations_match_generated() {
    let mut plugin = hooks_json(Agent::ClaudeCode);
    // Claude Code calls a plugin's own server by the plugin's name and the server's.
    let names_calls = Agent::ClaudeCode.spec().hooks.names_calls.unwrap();
    let before_a_tool = plugin["hooks"]["PreToolUse"].as_array_mut().unwrap();
    before_a_tool.push(names_calls("plugin:locksmith:locksmith"));
    plugin["description"] = "Locksmith guardrails: block secret reads and env dumps".into();
    let pretty = |v: &Value| serde_json::to_string_pretty(v).unwrap() + "\n";
    check("claude-code/hooks/hooks.json", pretty(&plugin));
    check("cursor/hooks.json", pretty(&hooks_json(Agent::Cursor)));
    check(
        "codex/config.toml",
        merge_mcp(
            Agent::Codex,
            Some(&merge_hooks(Agent::Codex, None).unwrap()),
        )
        .unwrap(),
    );
    check(
        "claude-code/.mcp.json",
        merge_mcp(Agent::ClaudeCode, None).unwrap(),
    );
    check("cursor/mcp.json", merge_mcp(Agent::Cursor, None).unwrap());
    // Any MCP client: the plain `mcpServers` stdio snippet, no hook and no secrets.
    check(
        "generic-mcp/mcp.json",
        merge_mcp(Agent::ClaudeCode, None).unwrap(),
    );
    check(
        "gemini-cli/settings.json",
        merge_mcp(
            Agent::GeminiCli,
            Some(&merge_hooks(Agent::GeminiCli, None).unwrap()),
        )
        .unwrap(),
    );
    check(
        "copilot/hooks/locksmith.json",
        merge_hooks(Agent::Copilot, None).unwrap(),
    );
    check("copilot/mcp.json", merge_mcp(Agent::Copilot, None).unwrap());
    check(
        "windsurf/hooks.v1.json",
        merge_hooks(Agent::Windsurf, None).unwrap(),
    );
    check(
        "windsurf/mcp_config.json",
        merge_mcp(Agent::Windsurf, None).unwrap(),
    );
    check("cline/PreToolUse", merge_hooks(Agent::Cline, None).unwrap());
    check(
        "opencode/plugins/locksmith.js",
        merge_hooks(Agent::OpenCode, None).unwrap(),
    );
    check(
        "opencode/opencode.json",
        merge_mcp(Agent::OpenCode, None).unwrap(),
    );
    check(
        "kiro/hooks/locksmith.json",
        merge_hooks(Agent::Kiro, None).unwrap(),
    );
    check(
        "kiro/settings/mcp.json",
        merge_mcp(Agent::Kiro, None).unwrap(),
    );
    check(
        "antigravity/hooks.json",
        merge_hooks(Agent::Antigravity, None).unwrap(),
    );
    check(
        "antigravity/mcp_config.json",
        merge_mcp(Agent::Antigravity, None).unwrap(),
    );
    let hub = "https://hub.example/mcp";
    check(
        "claude-code/.mcp.hub.json",
        merge_hub_mcp(Agent::ClaudeCode, None, hub).unwrap(),
    );
    check(
        "codex/config.hub.toml",
        merge_hub_mcp(Agent::Codex, None, hub).unwrap(),
    );
}

const TOKEN: &str = "ghp_TOKEN_CANARY_0123456789";

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn gateway_rewrite_json_replaces_only_named_entries_and_is_idempotent() {
    let text = format!(
        r#"{{"keep":1,"mcpServers":{{"github":{{"url":"https://x.test/mcp","headers":{{"Authorization":"Bearer {TOKEN}"}}}},"other":{{"command":"npx","env":{{"K":"v"}}}},"local":{{"command":"x"}}}}}}"#
    );
    for a in [Agent::ClaudeCode, Agent::Cursor, Agent::GeminiCli] {
        let r = rewrite_gateway_mcp(a, &text, &names(&["github", "absent"]))
            .unwrap()
            .expect("rewritten");
        assert_eq!(r.rewritten, ["github"]);
        assert!(
            !r.after.contains(TOKEN) && !r.after.contains("x.test"),
            "{a:?}"
        );
        // The preview text hides every value of the replaced entry.
        assert!(!r.masked_before.contains(TOKEN) && !r.masked_before.contains("x.test"));
        assert!(r.masked_before.contains("***"));
        let v: Value = serde_json::from_str(&r.after).unwrap();
        assert_eq!(v["keep"], 1);
        assert_eq!(
            v["mcpServers"]["github"],
            json!({"command":"smith","args":["mcp","bridge","github"]})
        );
        // Other entries are untouched, secrets in them included (doctor reports those).
        assert_eq!(
            v["mcpServers"]["other"],
            json!({"command":"npx","env":{"K":"v"}})
        );
        assert_eq!(v["mcpServers"]["local"], json!({"command":"x"}));
        assert!(
            rewrite_gateway_mcp(a, &r.after, &names(&["github"]))
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn gateway_rewrite_copilot_uses_servers_and_a_stdio_type() {
    let text = format!(
        r#"{{"servers":{{"github":{{"type":"http","url":"https://x.test","headers":{{"x-api-key":"{TOKEN}"}}}}}}}}"#
    );
    let r = rewrite_gateway_mcp(Agent::Copilot, &text, &names(&["github"]))
        .unwrap()
        .unwrap();
    let v: Value = serde_json::from_str(&r.after).unwrap();
    assert_eq!(
        v["servers"]["github"],
        json!({"type":"stdio","command":"smith","args":["mcp","bridge","github"]})
    );
    assert!(!r.after.contains(TOKEN) && !r.masked_before.contains(TOKEN));
    assert!(
        rewrite_gateway_mcp(Agent::Copilot, &r.after, &names(&["github"]))
            .unwrap()
            .is_none()
    );
}

#[test]
fn gateway_rewrite_codex_keeps_comments_and_other_tables() {
    let text = format!(
        "# mine\nmodel = \"x\"\n\n[mcp_servers.github]\nurl = \"https://x.test/mcp\"\nbearer_token = \"{TOKEN}\"\n\n[mcp_servers.github.env]\nGITHUB_TOKEN = \"{TOKEN}\"\n\n[mcp_servers.other]\ncommand = \"npx\"\n"
    );
    let r = rewrite_gateway_mcp(Agent::Codex, &text, &names(&["github"]))
        .unwrap()
        .unwrap();
    assert!(r.after.contains("# mine") && r.after.contains("[mcp_servers.other]"));
    assert!(
        !r.after.contains(TOKEN) && !r.after.contains("x.test"),
        "{}",
        r.after
    );
    assert!(!r.masked_before.contains(TOKEN), "{}", r.masked_before);
    let t: toml::Table = toml::from_str(&r.after).unwrap();
    assert_eq!(
        t["mcp_servers"]["github"]["command"].as_str(),
        Some("smith")
    );
    assert_eq!(
        t["mcp_servers"]["github"]["args"].as_array().unwrap().len(),
        3
    );
    assert!(t["mcp_servers"]["github"].get("env").is_none());
    assert!(
        rewrite_gateway_mcp(Agent::Codex, &r.after, &names(&["github"]))
            .unwrap()
            .is_none()
    );
    assert!(rewrite_gateway_mcp(Agent::Codex, "= =", &names(&["github"])).is_err());
    assert!(rewrite_gateway_mcp(Agent::ClaudeCode, "{oops", &names(&["github"])).is_err());
}

#[test]
fn credential_like_values_are_reported_by_name_only() {
    let json = format!(
        r#"{{"mcpServers":{{"a":{{"headers":{{"Authorization":"Bearer {TOKEN}","Accept":"x"}}}},"b":{{"env":{{"GITHUB_TOKEN":"{TOKEN}","LOG":"1","API_KEY":""}}}},"c":{{"headers":{{"X-Api-Key":"{TOKEN}"}}}},"d":{{"command":"x"}}}}}}"#
    );
    let f = mcp_credentials(Agent::ClaudeCode, &json);
    assert_eq!(
        f,
        vec![
            ("a".to_owned(), "Authorization".to_owned()),
            ("b".to_owned(), "GITHUB_TOKEN".to_owned()),
            ("c".to_owned(), "X-Api-Key".to_owned()),
        ]
    );
    assert!(!format!("{f:?}").contains(TOKEN));
    let toml = format!(
        "[mcp_servers.a]\n[mcp_servers.a.env]\nOPENAI_API_KEY = \"{TOKEN}\"\nMODE = \"x\"\n"
    );
    assert_eq!(
        mcp_credentials(Agent::Codex, &toml),
        vec![("a".to_owned(), "OPENAI_API_KEY".to_owned())]
    );
    assert!(mcp_credentials(Agent::ClaudeCode, "{oops").is_empty());
}

#[test]
fn opencode_credentials_and_gateway_rewrite_use_mcp_servers() {
    let cfg = r#"{"mcp":{"servers":{
        "a":{"type":"remote","url":"https://x","headers":{"Authorization":"Bearer t"},
             "oauth":{"client_id":"id","client_secret":"s"}},
        "b":{"type":"local","command":["x"],"environment":{"API_KEY":"k","PLAIN":"v"}},
        "c":{"type":"local","command":["y"],"environment":{"API_KEY":""}}}}}"#;
    let mut found = mcp_credentials(Agent::OpenCode, cfg);
    found.sort();
    assert_eq!(
        found,
        vec![
            ("a".into(), "Authorization".into()),
            ("a".into(), "client_secret".into()),
            ("b".into(), "API_KEY".into()),
        ]
    );
    // The V1-style top-level `mcpServers` key is not an OpenCode shape: nothing is read.
    assert!(
        mcp_credentials(
            Agent::OpenCode,
            r#"{"mcpServers":{"a":{"headers":{"Authorization":"x"}}}}"#
        )
        .is_empty()
    );
    let r = rewrite_gateway_mcp(Agent::OpenCode, cfg, &["a".into(), "zz".into()])
        .unwrap()
        .unwrap();
    assert_eq!(r.rewritten, vec!["a"]);
    let after: Value = serde_json::from_str(&r.after).unwrap();
    assert_eq!(
        after["mcp"]["servers"]["a"],
        json!({"type": "local", "command": ["smith", "mcp", "bridge", "a"]})
    );
    assert_eq!(after["mcp"]["servers"]["b"]["environment"]["API_KEY"], "k");
    assert!(!r.masked_before.contains("Bearer t") && r.masked_before.contains("***"));
    // Idempotent: the bridge entry is left alone.
    assert!(
        rewrite_gateway_mcp(Agent::OpenCode, &r.after, &["a".into()])
            .unwrap()
            .is_none()
    );
}
