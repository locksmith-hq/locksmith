//! Claude Code.

#[cfg(unix)]
mod sandbox;

use super::*;
#[cfg(unix)]
use crate::computer::json_in;
use serde_json::json;

/// With `.*` in it Claude Code reads this as a regular expression, which matches anywhere in a name unless anchored.
const MATCHER: &str = "^(Bash|Read|Edit|MultiEdit|Grep|Glob|mcp__.*)$";
/// The one written before MCP tools were judged.
const MATCHER_WAS: &str = "Bash|Read|Edit|MultiEdit|Grep|Glob";
#[cfg(unix)]
const FOLDER: &str = "CLAUDE_CONFIG_DIR";

pub(super) static SPEC: Spec = Spec {
    name: "Claude Code",
    id: "claude-code",
    hooks: Hooks {
        events: &["PreToolUse", "UserPromptSubmit"],
        protection: Protection::Prevention,
        entry,
        refusal: None,
        versioned: false,
        bare: false,
        under: "hooks",
        older: Some(older),
        names_calls: Some(names_calls),
    },
    repo: Repo {
        folders: &[".claude"],
        files: &[],
        hooks: ".claude/settings.json",
        merge: crate::repo::merge_settings,
        mcp: &[".mcp.json"],
        servers: Servers::Plain,
        mcp_by_hand: None,
        also_read: None,
    },
    #[cfg(unix)]
    user: User {
        moved_by: Some(FOLDER),
        hooks: settings,
        file: HookFile::Settings,
        go_on: None,
        // Beside its folder, or in it when the folder was moved.
        mcp: |home| vec![(servers(home), Servers::Typed)],
        locks_mcp: true,
        note: |home| {
            (json_in(&settings(home))["disableAllHooks"] == true).then_some(Note::HooksOff)
        },
        sandbox: Some(&sandbox::SANDBOX),
    },
    known_by: KnownBy {
        commands: &["claude"],
        processes: &[],
        apps: &[],
        extension: Some("anthropic.claude-code-"),
        // The native one is a file named after its version.
        folder: Some("/claude/versions/"),
        script: Some("/@anthropic-ai/claude-code/"),
    },
    remote_mcp: true,
};

/// Its MCP servers, and every project it was used in.
#[cfg(unix)]
fn servers(home: &Home) -> PathBuf {
    home.folder(FOLDER, "").join(".claude.json")
}

#[cfg(unix)]
fn settings(home: &Home) -> PathBuf {
    home.folder(FOLDER, ".claude").join("settings.json")
}

fn entry(event: &str, command: &str) -> Value {
    // A hook that crashes or hangs stops the call. Older versions than 2.1.295 ignore the key.
    let hooks =
        json!([{"type": "command", "command": command, "timeout": 10, "onFailure": "block"}]);
    if event == "PreToolUse" {
        json!({"matcher": MATCHER, "hooks": hooks})
    } else {
        json!({"hooks": hooks})
    }
}

/// As it was before it covered MCP tools and failures.
fn older(today: &Value) -> Value {
    let mut was = today.clone();
    if let Some(m) = was.get_mut("matcher") {
        *m = MATCHER_WAS.into();
    }
    if let Some(hook) = was["hooks"][0].as_object_mut() {
        hook.remove("onFailure");
    }
    was
}

/// Claude Code's calls to an MCP server say the id of the call only. This says, before each, which conversation it is
/// of, over the connection the call takes. One that fails holds nothing up.
fn names_calls(server: &str) -> Value {
    json!({
        "matcher": format!("^mcp__{}__.*$", server.replace(':', "_")),
        "hooks": [{
            "type": "mcp_tool",
            "server": server,
            "tool": NAMES_CALLS,
            "input": {"conversation": "${session_id}", "call": "${tool_use_id}"},
            "timeout": 5,
        }],
    })
}
