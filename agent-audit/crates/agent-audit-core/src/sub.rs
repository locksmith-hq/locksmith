//! Sub-agents: agents that an agent starts for a part of its work. Who made a call, and which one a call starts, by id and
//! name alone. What a sub-agent was told to do is never kept here, because the rows of calls can leave the computer.
use crate::logs::is_id;
use crate::row::Sub;
use serde_json::Value;

/// Tools with which agents start one. Codex puts the name of a tool's group right before it.
fn is_start(tool: &str) -> bool {
    let t = tool.to_ascii_lowercase();
    matches!(t.as_str(), "agent" | "task" | "invoke_agent")
        || t.ends_with("spawn_agent")
        || t.ends_with("spawn_teammate")
        || ["", "run", "use", "start", "invoke", "launch"]
            .iter()
            .any(|verb| {
                t.strip_prefix(verb)
                    .map(|r| r.trim_start_matches('_'))
                    .is_some_and(|r| {
                        matches!(r, "subagent" | "subagents" | "sub_agent" | "sub_agents")
                    })
            })
}

/// A name as agents give one, and nothing that could be a sentence.
fn name(v: Option<&Value>) -> &str {
    v.and_then(Value::as_str)
        .filter(|s| s.len() <= 64 && is_id(s))
        .unwrap_or("")
}

fn first<'a>(v: &'a Value, keys: &[&str]) -> &'a str {
    let all = || {
        keys.iter()
            .map(|k| name(v.get(k)))
            .filter(|s| !s.is_empty())
    };
    // Codex calls one without a role that, and has a name for its task beside it.
    all()
        .find(|s| *s != "default")
        .or(all().next())
        .unwrap_or("")
}

/// The name of the sub-agent that this call starts, where it has one.
pub(crate) fn starts(tool: &str, input: Option<&Value>) -> String {
    const NAMES: &[&str] = &[
        "subagent_type",
        "agent_type",
        "subagent_name",
        "agent_name",
        "task_name",
        "agentId",
    ];
    if !is_start(tool) {
        return String::new();
    }
    match input {
        // Some agents send the input as text that holds JSON.
        Some(Value::String(s)) => serde_json::from_str::<Value>(s)
            .map(|v| first(&v, NAMES).to_owned())
            .unwrap_or_default(),
        Some(v) => first(v, NAMES).to_owned(),
        None => String::new(),
    }
}

/// The sub-agent that called a hook.
pub(crate) fn of_hook(v: &Value) -> Sub {
    let id = first(v, &["agent_id", "agentId"]);
    let kind = first(v, &["agent_type", "agentType"]);
    // Cline gives the agent itself an id too, and says that nothing is above it.
    let above = ["parent_agent_id", "parentAgentId"]
        .iter()
        .find_map(|k| v.get(k));
    if id.is_empty() || kind.is_empty() && above.is_some_and(Value::is_null) {
        return Sub::default();
    }
    Sub {
        id: id.into(),
        kind: kind.into(),
        ..Sub::default()
    }
}

/// What a line of an agent's own file says of whose work the file is.
pub(crate) enum Whose {
    /// The agent's own, from this line on.
    Main,
    /// A sub-agent's. `of`: the conversation it was started from, when the line says that.
    Sub { sub: Sub, of: Option<String> },
}

pub(crate) fn of_line(v: &Value) -> Option<Whose> {
    let sub = |id: &str, kind: &str, of: Option<&str>| {
        (!id.is_empty()).then(|| Whose::Sub {
            sub: Sub {
                id: id.into(),
                kind: kind.into(),
                ..Sub::default()
            },
            of: of.filter(|s| is_id(s)).map(str::to_owned),
        })
    };
    // Claude Code, in every line.
    match v.get("isSidechain").and_then(Value::as_bool) {
        Some(true) => return sub(name(v.get("agentId")), "", None),
        Some(false) => return Some(Whose::Main),
        None => {}
    }
    // Codex, in the first line.
    if let Some(said) = v.get("payload").filter(|_| v["type"] == "session_meta") {
        let spawned = said.pointer("/source/subagent/thread_spawn")?;
        let task = spawned["agent_path"].as_str().unwrap_or("");
        let task = Value::from(task.rsplit('/').next().unwrap_or(""));
        let kind = match name(spawned.get("agent_role")) {
            "" | "default" => name(Some(&task)),
            role => role,
        };
        return sub(name(said.get("id")), kind, None);
    }
    // Gemini CLI, in the first line.
    if v.get("projectHash").is_some() && v["kind"] == "subagent" {
        return sub(name(v.get("sessionId")), "", None);
    }
    // Cline.
    if v["agent"] == "subagent" {
        let of = v["sessionId"].as_str().and_then(|s| s.split_once("__"));
        return sub(name(v.pointer("/origin/subagent")), "", of.map(|x| x.0));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_a_tool_that_starts_a_sub_agent_names_one_and_never_with_a_sentence() {
        for (tool, input, is) in [
            (
                "Agent",
                json!({"subagent_type": "Explore", "prompt": "Look"}),
                "Explore",
            ),
            (
                "Task",
                json!({"subagent_type": "general-purpose"}),
                "general-purpose",
            ),
            (
                "collaborationspawn_agent",
                json!({"task_name": "count_products", "message": "x"}),
                "count_products",
            ),
            (
                "spawn_agent",
                json!({"agent_type": "default", "task_name": "count"}),
                "count",
            ),
            ("spawn_agent", json!({"agent_type": "default"}), "default"),
            (
                "invoke_agent",
                json!({"agent_name": "generalist"}),
                "generalist",
            ),
            ("task", json!("{\"subagent_type\":\"general\"}"), "general"),
            ("run_subagent", json!({"task": "Count"}), ""),
            (
                "Agent",
                json!({"subagent_type": "count the products of the shop"}),
                "",
            ),
            ("TaskCreate", json!({"subagent_type": "Explore"}), ""),
            ("Bash", json!({"agent_name": "x"}), ""),
            ("task", json!("no json"), ""),
        ] {
            assert_eq!(starts(tool, Some(&input)), is, "{tool} {input}");
        }
        assert_eq!(starts("Agent", None), "");
        for tool in [
            "use_subagent",
            "subagent",
            "invokeSubAgent",
            "team_spawn_teammate",
        ] {
            assert!(is_start(tool), "{tool}");
        }
    }

    #[test]
    fn a_hook_says_which_sub_agent_called_it() {
        for (v, id, kind) in [
            // Claude Code and Codex. The type alone is of an agent that was started with one.
            (
                json!({"session_id": "s", "agent_id": "a1", "agent_type": "Explore"}),
                "a1",
                "Explore",
            ),
            (json!({"session_id": "s", "agent_type": "reviewer"}), "", ""),
            // Cline.
            (
                json!({"agent_id": "agent_1", "parent_agent_id": null}),
                "",
                "",
            ),
            (
                json!({"agent_id": "agent_2", "parent_agent_id": "agent_1"}),
                "agent_2",
                "",
            ),
            // Copilot.
            (
                json!({"agentId": "b", "agentType": "task", "parentAgentId": null}),
                "b",
                "task",
            ),
            (json!({"sessionId": "s"}), "", ""),
        ] {
            let sub = of_hook(&v);
            assert_eq!((sub.id.as_str(), sub.kind.as_str()), (id, kind), "{v}");
        }
    }
}
