# integrations/

Thin agent, IDE and CI plugins. They call `smith hook` or `locksmith-mcp` and contain no security logic.

Language rule: TypeScript/JavaScript only, managed with npm. Decisions about secrets, policy or licensing belong in Rust, not here.

Hook config files here (`claude-code/hooks/hooks.json`, `cursor/hooks.json`, `codex/config.toml`, plus the MCP snippets `claude-code/.mcp.json`, `cursor/mcp.json`, `generic-mcp/mcp.json`, and the Gemini CLI, Antigravity, Copilot, Windsurf, Cline, OpenCode and Kiro files listed below)
are generated from `crates/ls-agents`; a unit test fails on drift. Regenerate with
`UPDATE_INTEGRATIONS=1 cargo test -p ls-agents`.

## Agent policy (human-owned)

`locksmith_start_session` grants an agent a session without the passphrase only inside
`agent-policy.toml` in the Locksmith config dir (outside any git work tree, owned by you, not
group/other-writable; read at unlock). For those sessions `smith run` injects only the `inject`
keys; every other key is relay-only (http token), and the relay sends a key only to the hosts listed
for it here, never to hosts from `.locksmith.toml`:

```toml
max_ttl_secs = 3600
scopes = ["run", "http"]
[relay]
allow_private = ["10.0.0.12:443"]    # exact ip:port of an internal HTTPS upstream (the relay speaks TLS)
[projects.default]
envs = ["development"]
inject = ["DATABASE_URL"]            # optional; default: nothing injectable
[projects.default.http.LANGFUSE_SECRET_KEY]
hosts = ["us.cloud.langfuse.com"]
```

Limits: the relay redacts the exact value and its standard encodings in responses; an approved host
that reflects the key in another form is out of scope, so choose hosts with care. Keys in `inject`
reach a process the agent controls, which can print them transformed: inject only what a trusted
command needs.

## Claude Code plugin

`integrations/claude-code` is a Claude Code plugin (`.claude-plugin/plugin.json`, hooks, `.mcp.json`, `skills/`, `commands/`), listed by the marketplace at `.claude-plugin/marketplace.json` in the repo root. Install with `/plugin marketplace add <repo>` then `/plugin install locksmith@locksmith`; validate with `claude plugin validate .`. `plugin.json` `version` must equal the workspace version (checked by `cargo test -p smith-cli`). Skills and commands are hand-written; only hooks and `.mcp.json` are generated.

## Claude plugin for a Locksmith gateway (no local install)

`integrations/claude-gateway` is a second Claude plugin, `locksmith-gateway`, for working through a hosted or self-hosted Locksmith gateway instead of a local vault. It needs no binary: the gateway's `/mcp` is an OAuth-protected MCP server, and Claude signs in through the console's Connect page (the agent is created for the app and granted the secrets its person may use). This repository's marketplace lists it for Locksmith Cloud (`/plugin install locksmith-gateway@locksmith`); a test or self-hosted deployment lists its own copy in its own marketplace with its gateway address built into `.mcp.json`, so nobody types a URL. See its README.

## The whole computer

The files here are for one repository. The same hook and MCP server can go into each agent's own settings
in the home folder, for every project: `ls_agents::computer::set_up` in `crates/ls-agents`, which the desktop
app calls again and again once the user turned agent hooks on there. It adds only our entries, points at the installed programs by their full path,
and puts back what was removed. Three things differ from `smith init`:

- When `smith` is gone, the hook lets the agent go on, so deleting the app does not stop every agent.
- Codex runs a new or changed hook only after its user approves it with `/hooks`. We report that and
  never write the approval.
- Cline runs one script per event. A script that is there already is kept and still answers.

Known gaps:

- `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME`, `COPILOT_HOME`, `CLINE_DIR` and `XDG_CONFIG_HOME` are
  followed when the process that does the set-up has them. An app started from the desktop often does
  not get variables that are set only for the terminal. The agent then reads a folder we did not write
  to, and has no hook.
- The MCP server is started with `--agent <id>`. `locksmith-mcp` does not use it yet.

Tried on 2026-12-25 with Claude Code 2.1.358, Codex 0.180.0 (its approval step skipped with its own flag), Gemini CLI 0.74.1,
Copilot CLI 1.0.129, OpenCode 1.19.6 and Cline 3.0.77 on Linux:
none sent the value in a `.env` file to the model.

## Supported agents

`smith init --yes` detects the agents in a repository and merges the hook and MCP entries for each.
The protection label is what `smith doctor` prints: **prevention** means a blocking pre-tool hook
denies secret reads and environment dumps; **none** means only the MCP server is wired and nothing
blocks the agent's own shell.

| Agent | Directory | Install | Protection |
|---|---|---|---|
| Claude Code | `claude-code` | `/plugin marketplace add <repo>` then `/plugin install locksmith@locksmith`, or `smith init` | prevention |
| Cursor | `cursor` | `smith init` (`.cursor/hooks.json`, `.cursor/mcp.json`) | prevention (the `Grep` hook is docs-derived, not yet confirmed live) |
| Codex | `codex` | `smith init` (`.codex/config.toml`), then trust the project and review its hooks once with `/hooks` | prevention (confirmed live with Codex CLI 0.177) |
| Gemini CLI | `gemini-cli` | `smith init`, then trust the folder in `gemini` | prevention (needs a trusted folder; confirmed live with Gemini CLI 0.73) |
| Antigravity (app, IDE, `agy`) | `antigravity` | `smith init` (`.agents/hooks.json`, `.agents/mcp_config.json`) | prevention on your own computer (confirmed with `agy` 1.6.7); not in Remote Agents, its cloud |
| Copilot (VS Code agent mode, CLI) | `copilot` | `smith init` (`.github/hooks/locksmith.json`, `.vscode/mcp.json`) | prevention (the hook blocks on its own before Copilot's fail-open timeout; docs-derived, not yet confirmed live) |
| Cline | `cline` | `smith init` (`.clinerules/hooks/PreToolUse`; add the MCP server by hand in Cline's MCP Servers panel) | prevention (confirmed live with Cline CLI 3.0.76; a block ends the whole run; VS Code extension unconfirmed) |
| OpenCode | `opencode` | `smith init` (`.opencode/plugins/locksmith.js`, `opencode.json`) | prevention (confirmed live with OpenCode 1.19.6) |
| Kiro | `kiro` | `smith init` (`.kiro/hooks/locksmith.json`, `.kiro/settings/mcp.json`) | unknown, not protected (docs-derived payload, not yet confirmed live) |
| Windsurf (Devin Desktop) | `windsurf` | `smith init` (`.devin/hooks.v1.json`, `.devin/mcp_config.json`) | unknown, not protected (docs-derived payload, not yet confirmed live) |
| Any other MCP client | `generic-mcp` | merge `mcp.json` by hand | none |

Each directory's README states what is blocked and the known gaps. Regenerate every generated file
with `UPDATE_INTEGRATIONS=1 cargo test -p ls-agents`.

Test commands for each integration: [docs/testing.md](../docs/testing.md).
