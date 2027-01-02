//! Agent adapters: translate one agent's hook JSON into an `Event` and a `Decision` back into
//! that agent's answer (design D1). Schemas verified against the agents' docs, see
//! `tests/fixtures/README.md`. The engine (`decide`) never sees JSON.

pub mod antigravity;
pub mod claude_code;
pub mod cline;
pub mod codex;
pub mod copilot;
pub mod cursor;
pub mod gemini_cli;
pub mod kiro;
pub mod opencode;
pub mod windsurf;

use crate::{Decision, Event, Vault, decide};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// What the hook process prints and its exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Out {
    pub stdout: String,
    pub stderr: String,
    pub code: u8,
}

impl Out {
    pub fn json(v: Value) -> Self {
        Out {
            stdout: v.to_string(),
            stderr: String::new(),
            code: 0,
        }
    }
    /// Exit 0 with no output: the agent's normal flow continues.
    pub fn silent() -> Self {
        Out {
            stdout: String::new(),
            stderr: String::new(),
            code: 0,
        }
    }
    /// Exit 2 with the reason on stderr (blocking error for Claude Code and Codex).
    pub fn block_stderr(msg: &str) -> Self {
        Out {
            stdout: String::new(),
            stderr: format!("{msg}\n"),
            code: 2,
        }
    }
}

pub const MALFORMED: &str = "Locksmith hook could not read the event; run `smith doctor`";

pub struct Handled {
    pub out: Out,
    pub decision: Decision,
    /// What to put in the audit record: the command or path; the literal "prompt" for prompts.
    pub target: String,
}

pub(crate) fn field<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// The path and glob of a doc-derived search tool's arguments, or `None` (the caller denies) when
/// the arguments cannot be trusted: not an object, the path or glob key holds a non-string, neither
/// is set, or a key outside `path_key`, `glob_key` and `other` holds a string, array or object.
/// Such a key may be a misnamed path or glob (decision P3-2: a wrong guess must deny); a bool,
/// number or null cannot name a file, so option flags and counts pass.
pub(crate) fn search_args(
    args: &Value,
    path_key: &str,
    glob_key: &str,
    other: &[&str],
) -> Option<(Option<PathBuf>, Option<String>)> {
    let known = args.as_object()?.iter().all(|(k, v)| {
        if k == path_key || k == glob_key {
            v.is_string()
        } else {
            other.contains(&k.as_str()) || v.is_boolean() || v.is_number() || v.is_null()
        }
    });
    let path = field(args, path_key).map(PathBuf::from);
    let glob = field(args, glob_key).map(String::from);
    (known && (path.is_some() || glob.is_some())).then_some((path, glob))
}

pub(crate) fn cwd_of(v: &Value) -> PathBuf {
    PathBuf::from(field(v, "cwd").unwrap_or("."))
}

pub fn target_of(ev: &Event) -> String {
    match ev {
        Event::Shell { command, .. } => command.clone(),
        Event::Read { path, .. } | Event::Edit { path, .. } => path.display().to_string(),
        Event::Search { path, glob, .. } => path
            .as_ref()
            .map(|p| p.display().to_string())
            .or_else(|| glob.clone())
            .unwrap_or_default(),
        Event::Prompt { .. } => "prompt".into(),
        Event::Arg { arg, .. } => arg.clone(),
    }
}

/// The agent's blocking answer when the hook cannot decide (malformed input, a crash, or no
/// decision before the agent's timeout). `None` means an unknown agent.
pub fn cannot_decide(agent: &str, event: &str) -> Option<Out> {
    Some(match agent {
        "claude-code" => claude_code::malformed(event),
        "cursor" => cursor::malformed(event),
        "codex" => codex::malformed(event),
        "gemini-cli" => gemini_cli::malformed(event),
        "copilot" => copilot::malformed(event),
        "cline" => cline::malformed(event),
        "opencode" => opencode::malformed(event),
        "kiro" => kiro::malformed(event),
        "windsurf" => windsurf::malformed(event),
        "antigravity" => antigravity::malformed(event),
        _ => return None,
    })
}

/// The agent's own id of the conversation this hook runs in, which every agent gives its hooks. It is the same for the
/// whole conversation, also when a later run of the agent goes on with it.
pub fn conversation(input: &str) -> Option<String> {
    let v: Value = serde_json::from_str(input).ok()?;
    // Cline gives each agent of a conversation an id of its own (`taskId`), and beside it that of the conversation.
    let root = v
        .get("sessionContext")
        .and_then(|c| field(c, "rootSessionId"));
    let names = [
        // Antigravity gives a helper an id of its own, and beside it that of the conversation.
        "rootConversationId",
        "conversationId",
        "session_id",
        "sessionId",
        "sessionID",
        "conversation_id",
        "taskId",
        "trajectory_id",
    ];
    let id = root.or_else(|| names.iter().find_map(|k| field(&v, k)))?;
    let good = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':');
    (id.len() <= 200 && id.bytes().all(good)).then(|| id.to_owned())
}

/// Parse, decide, render. `None` means an unknown agent.
pub fn handle(agent: &str, event: &str, input: &str, v: &dyn Vault) -> Option<Handled> {
    type Parse = fn(&str, &Value) -> Option<Event>;
    type Render = fn(&str, &Decision) -> Out;
    type Bad = fn(&str) -> Out;
    let (parse, render, bad): (Parse, Render, Bad) = match agent {
        "claude-code" => (
            claude_code::parse,
            claude_code::render,
            claude_code::malformed,
        ),
        "cursor" => (cursor::parse, cursor::render, cursor::malformed),
        "codex" => (codex::parse, codex::render, codex::malformed),
        "gemini-cli" => (gemini_cli::parse, gemini_cli::render, gemini_cli::malformed),
        "copilot" => (copilot::parse, copilot::render, copilot::malformed),
        "cline" => (cline::parse, cline::render, cline::malformed),
        "opencode" => (opencode::parse, opencode::render, opencode::malformed),
        "kiro" => (kiro::parse, kiro::render, kiro::malformed),
        "windsurf" => (windsurf::parse, windsurf::render, windsurf::malformed),
        "antigravity" => (
            antigravity::parse,
            antigravity::render,
            antigravity::malformed,
        ),
        _ => return None,
    };
    let bad_in = || Handled {
        out: bad(event),
        decision: Decision::Deny {
            rule: "bad-hook-input",
            reason: MALFORMED.into(),
            alternative: "run `smith doctor`".into(),
            kept: None,
        },
        target: String::new(),
    };
    let Ok(json) = serde_json::from_str::<Value>(input) else {
        return Some(bad_in());
    };
    if !json.is_object() {
        return Some(bad_in());
    }
    // A tool call may yield several events (several files, or every string in its input); the
    // first one that is not allowed decides.
    let events = match guard(agent).map(|g| ((g.call)(event, &json), g)) {
        Some((Call::Unrecognised, _)) => return Some(bad_in()),
        Some((Call::Tool { name, input, cwd }, g)) => {
            match guarded_events(&g, &name, &input, cwd) {
                Some(events) => events,
                None => return Some(bad_in()),
            }
        }
        Some((Call::NotTool, _)) | None => match mcp_events(agent, event, &json) {
            Some(events) => events,
            None => parse(event, &json).into_iter().collect(),
        },
    };
    let mut first = None;
    for ev in &events {
        let decision = decide(ev, v);
        if decision != Decision::Allow {
            return Some(Handled {
                out: render(event, &decision),
                target: target_of(ev),
                decision,
            });
        }
        first.get_or_insert(ev);
    }
    Some(Handled {
        out: render(event, &Decision::Allow),
        decision: Decision::Allow,
        target: first.map(target_of).unwrap_or_default(),
    })
}

/// A pre-tool payload of a doc-derived adapter (Gemini CLI, Copilot, Cline; decision P3-2),
/// reduced to the tool name and its input.
pub(crate) enum Call {
    /// Not a tool event (a prompt event): the adapter's `parse` handles it.
    NotTool,
    /// A tool event whose tool name or input object is not under the expected keys, or that
    /// carries two namings at once. Always denies: a tool that cannot be identified never
    /// passes as an unknown one.
    Unrecognised,
    /// `input` is always a JSON object.
    Tool {
        name: String,
        input: Value,
        cwd: PathBuf,
    },
}

/// A tool input as a JSON object: an object, or a string holding one; anything else is `None`.
pub(crate) fn input_object(v: Option<&Value>) -> Option<Value> {
    let v = match v? {
        Value::String(s) => serde_json::from_str::<Value>(s).ok()?,
        o => o.clone(),
    };
    v.is_object().then_some(v)
}

/// The fail-closed checks of a doc-derived adapter.
struct Guard {
    call: fn(&str, &Value) -> Call,
    /// Tools whose input is checked; any other tool name passes as unknown.
    known: &'static [&'static str],
    /// The events of a known tool's primary arguments, or `None` (deny) when they do not parse.
    primary: fn(&str, &Value, PathBuf) -> Option<Vec<Event>>,
    /// Keys of a known tool that hold a shell command (only keys that tool uses).
    shell: fn(&str) -> &'static [&'static str],
    /// Keys of a known tool that hold content or a search pattern, not a file name (only keys
    /// that tool uses).
    content: fn(&str) -> &'static [&'static str],
}

fn guard(agent: &str) -> Option<Guard> {
    Some(match agent {
        "gemini-cli" => Guard {
            call: gemini_cli::call,
            known: gemini_cli::KNOWN_TOOLS,
            primary: gemini_cli::primary,
            shell: gemini_cli::shell_keys,
            content: gemini_cli::content_keys,
        },
        "copilot" => Guard {
            call: copilot::call,
            known: copilot::KNOWN_TOOLS,
            primary: copilot::primary,
            shell: copilot::shell_keys,
            content: copilot::content_keys,
        },
        "cline" => Guard {
            call: cline::call,
            known: cline::KNOWN_TOOLS,
            primary: cline::primary,
            shell: cline::shell_keys,
            content: cline::content_keys,
        },
        "opencode" => Guard {
            call: opencode::call,
            known: opencode::KNOWN_TOOLS,
            primary: opencode::primary,
            shell: opencode::shell_keys,
            content: opencode::content_keys,
        },
        "cursor" => Guard {
            call: cursor::call,
            known: cursor::KNOWN_TOOLS,
            primary: cursor::primary,
            shell: cursor::shell_keys,
            content: cursor::content_keys,
        },
        "kiro" => Guard {
            call: kiro::call,
            known: kiro::KNOWN_TOOLS,
            primary: kiro::primary,
            shell: kiro::shell_keys,
            content: kiro::content_keys,
        },
        "windsurf" => Guard {
            call: windsurf::call,
            known: windsurf::KNOWN_TOOLS,
            primary: windsurf::primary,
            shell: windsurf::shell_keys,
            content: windsurf::content_keys,
        },
        "antigravity" => Guard {
            call: antigravity::call,
            known: antigravity::KNOWN_TOOLS,
            primary: antigravity::primary,
            shell: antigravity::shell_keys,
            content: antigravity::content_keys,
        },
        _ => return None,
    })
}

/// Which keys of a known tool decide how its strings are judged.
struct Keys<'k> {
    /// Keys that hold a shell command: every string under one, at any depth, is a shell command.
    shell: &'k [&'k str],
    /// Keys that hold content or a search pattern: a string held directly by one is skipped.
    content: &'k [&'k str],
    /// Whether a string outside the shell keys may still be a command. False for tools whose inputs are often prose.
    any_may_run: bool,
    /// Whether the tool may show a file: only then is a string outside the shell keys judged as a path.
    shows_files: bool,
}

/// Keys of MCP tools that hold a command, and keys that hold text or a search, by common use: the tools themselves are
/// not known here.
const MCP_SHELL: &[&str] = &["command", "cmd", "commands"];
const MCP_CONTENT: &[&str] = &[
    "body",
    "code",
    "content",
    "contents",
    "description",
    "message",
    "new_string",
    "newText",
    "old_string",
    "oldText",
    "pattern",
    "prompt",
    "q",
    "query",
    "sql",
    "text",
    "title",
];

/// The name and the input of an MCP tool call, in an agent whose calls are known for one. Claude Code and Codex both name
/// such a tool `mcp__<server>__<tool>`.
fn mcp_call(agent: &str, event: &str, v: &Value) -> Option<(String, Value)> {
    if agent == "antigravity" {
        return antigravity::mcp(event, v);
    }
    if !matches!(agent, "claude-code" | "codex") || event != "PreToolUse" {
        return None;
    }
    let (_, tool) = field(v, "tool_name")?
        .strip_prefix("mcp__")?
        .rsplit_once("__")?;
    let input = v.get("tool_input").cloned().unwrap_or_default();
    Some((tool.to_owned(), input))
}

/// The events of an MCP tool call: every string that may name a file, and every command. `None` when it is another kind
/// of call.
fn mcp_events(agent: &str, event: &str, v: &Value) -> Option<Vec<Event>> {
    let (tool, input) = mcp_call(agent, event, v)?;
    // By their name these return no file content. A command in their input runs all the same.
    let shows_files = tool.contains("read")
        || !["write", "delete", "list"]
            .iter()
            .any(|w| tool.starts_with(w));
    let keys = Keys {
        shell: MCP_SHELL,
        content: MCP_CONTENT,
        any_may_run: false,
        shows_files,
    };
    let mut events = Vec::new();
    input_events(&input, None, false, &keys, &cwd_of(v), &mut events);
    // A sentence that ends in a file's name is not a path.
    events.retain(|e| match e {
        Event::Arg { arg, cwd } => !arg.contains(char::is_whitespace) || cwd.join(arg).is_file(),
        _ => true,
    });
    Some(events)
}

/// Every non-empty string in a tool input at any depth (arrays included), turned into events:
/// a shell command when it sits anywhere under a `shell` key, nothing when held directly by a
/// `content` key (an array's items count as held by the array's key), otherwise an `Arg`. In a
/// shell tool (one with shell keys) such an `Arg` is also shell-analysed, since a command under a
/// misnamed key would run just the same.
fn input_events(
    v: &Value,
    key: Option<&str>,
    in_shell: bool,
    k: &Keys,
    cwd: &Path,
    out: &mut Vec<Event>,
) {
    let in_shell = in_shell || key.is_some_and(|key| k.shell.contains(&key));
    match v {
        Value::String(s) if s.is_empty() => {}
        Value::String(s) if in_shell => {
            out.push(Event::Shell {
                command: s.clone(),
                cwd: cwd.to_path_buf(),
            });
            // One word of a command given as a list (`["cat", ".env"]`).
            if !k.any_may_run {
                out.push(Event::Arg {
                    arg: s.clone(),
                    cwd: cwd.to_path_buf(),
                });
            }
        }
        Value::String(s) if !key.is_some_and(|key| k.content.contains(&key)) => {
            if k.shows_files {
                out.push(Event::Arg {
                    arg: s.clone(),
                    cwd: cwd.to_path_buf(),
                });
            }
            if k.any_may_run {
                out.push(Event::Shell {
                    command: s.clone(),
                    cwd: cwd.to_path_buf(),
                });
            }
        }
        Value::Array(a) => a
            .iter()
            .for_each(|e| input_events(e, key, in_shell, k, cwd, out)),
        Value::Object(o) => o
            .iter()
            .for_each(|(key, e)| input_events(e, Some(key), in_shell, k, cwd, out)),
        _ => {}
    }
}

/// The events of a doc-derived tool call: its primary arguments, every string under one of the
/// tool's shell keys as a shell command, and every other string judged as a path or glob, so a
/// command or path under a misnamed key beside a decoy one still meets the policy (decision
/// P3-2). `None` denies.
fn guarded_events(g: &Guard, name: &str, input: &Value, cwd: PathBuf) -> Option<Vec<Event>> {
    if !g.known.contains(&name) {
        return Some(Vec::new());
    }
    let mut events = (g.primary)(name, input, cwd.clone())?;
    let keys = Keys {
        shell: (g.shell)(name),
        content: (g.content)(name),
        any_may_run: !(g.shell)(name).is_empty(),
        shows_files: true,
    };
    input_events(input, None, false, &keys, &cwd, &mut events);
    Some(events)
}
