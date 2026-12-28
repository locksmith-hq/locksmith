//! Which conversation of the agent a hook runs in, for each agent that Locksmith has a hook for.
use ls_hooks::adapters::conversation;

#[test]
fn every_agent_says_which_conversation_its_hook_runs_in() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for (agent, key) in [
        ("claude-code", "session_id"),
        ("codex", "session_id"),
        ("gemini-cli", "session_id"),
        ("copilot", "sessionId"),
        ("cursor", "conversation_id"),
        ("cline", "taskId"),
        ("kiro", "session_id"),
        ("windsurf", "session_id"),
    ] {
        let mut known = 0;
        for f in std::fs::read_dir(dir.join(agent)).unwrap() {
            let f = f.unwrap().path();
            if !f.to_string_lossy().ends_with(".in.json") {
                continue;
            }
            let text = std::fs::read_to_string(&f).unwrap();
            let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
            let root = v["sessionContext"]["rootSessionId"].as_str();
            if let Some(id) = root.or(v[key].as_str()) {
                assert_eq!(conversation(&text).as_deref(), Some(id), "{}", f.display());
                known += 1;
            }
        }
        println!("{agent}: {known}");
        assert!(known > 0, "{agent}");
    }
}

/// The plugin that Locksmith writes for `OpenCode` passes it on beside the tool and its arguments.
#[test]
fn the_plugin_of_open_code_passes_it_on() {
    let plugin = include_str!("../../../integrations/opencode/plugins/locksmith.js");
    assert!(plugin.contains("sessionID: input.sessionID"));
    let input = r#"{"tool":"bash","sessionID":"ses_1","args":{"command":"ls"}}"#;
    assert_eq!(conversation(input).as_deref(), Some("ses_1"));
}

#[test]
fn only_an_id_is_taken() {
    let long = format!(r#"{{"session_id":"{}"}}"#, "a".repeat(201));
    for input in [
        "",
        "[]",
        "{}",
        r#"{"session_id":""}"#,
        r#"{"session_id":7}"#,
        r#"{"session_id":"a b"}"#,
        r#"{"session_id":"a\nb"}"#,
        long.as_str(),
    ] {
        assert_eq!(conversation(input), None, "{input}");
    }
}
