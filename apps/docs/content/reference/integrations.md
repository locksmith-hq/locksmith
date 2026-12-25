---
description: The agent integrations in the repository, the files each one sets up, and how they are generated.
nav: Agent integrations
---

# Agent integrations

Each supported agent has a folder under
[`integrations/`](https://github.com/locksmith-hq/locksmith/tree/main/integrations). The integrations are thin: they
call `smith hook` or the Locksmith MCP server and hold no security logic of their own.

| Agent | Folder | Files `smith init` writes |
|---|---|---|
| Claude Code | `claude-code` | `.claude/settings.json`, `.mcp.json` (or install the plugin instead) |
| Cursor | `cursor` | `.cursor/hooks.json`, `.cursor/mcp.json` |
| Codex | `codex` | `.codex/config.toml` |
| Gemini CLI | `gemini-cli` | `.gemini/settings.json` |
| GitHub Copilot | `copilot` | `.github/hooks/locksmith.json`, `.vscode/mcp.json` |
| Cline | `cline` | `.clinerules/hooks/PreToolUse` |
| OpenCode | `opencode` | `.opencode/plugins/locksmith.js`, `opencode.json` |
| Kiro | `kiro` | `.kiro/hooks/locksmith.json`, `.kiro/settings/mcp.json` |
| Windsurf (Devin Desktop) | `windsurf` | `.devin/hooks.v1.json`, `.devin/mcp_config.json` |
| Any MCP client | `generic-mcp` | `mcp.json`, merged by hand |
| Claude through a gateway | `claude-gateway` | nothing local: a plugin that signs in to a gateway's MCP server |
| GitHub Actions | `github-action` | nothing local: an action that signs a job in with its own GitHub identity (`smith login --workload github`) |
| GitHub Actions, secret scan | `github-scan` | nothing local: an action that scans a repository in its own job and reports where keys are (`smith scan --report`); the server cannot read the keys |

The hook and MCP files are generated from one source in the `smith` CLI, and a test fails when a committed file
differs from it. Each folder's README says what is blocked and what the known gaps are.

Which agents are protected, and how: [Connect an agent](../get-started/connect-an-agent.md#supported-agents).
