# Windsurf (Devin Desktop)

Windsurf is now Devin Desktop (Devin Local), which uses the Devin CLI's hooks and config.
`hooks.v1.json` is its `PreToolUse` and `UserPromptSubmit` command hook and `mcp_config.json` the
MCP entry (both generated from `crates/smith-cli/src/agents.rs`). `smith init` writes
`.devin/hooks.v1.json` (the file is the hooks object itself, with no `hooks` key; other hooks are
kept) and merges the `locksmith` server into `.devin/mcp_config.json`. The old
`.windsurf/hooks.json` and its `pre_*` events are not read by Devin Desktop.

**Protection: unknown, not protected by a preventing hook.** Devin documents a blocking
`PreToolUse` hook (https://docs.devin.ai/cli/extensibility/hooks/overview.md): only exit 2 blocks;
any other exit, a timeout or unreadable output lets the tool run. `smith hook windsurf` therefore
exits 2 (with `{"decision":"block","reason":...}` on stdout) for every denial, for a payload it
cannot read, when it panics, and when it cannot decide within 7 s; the wrapper does the same when
`smith` is missing. `smith doctor` still labels it unknown because the payload is doc-derived, not
recorded from a running Devin Desktop.

What is checked: the documented built-in tools `exec`, `read`, `write`, `edit`, `apply_patch`,
`grep` and `glob`. Only `exec`'s `command` argument is documented, so every string in a known
tool's input is judged as a path or glob, and in `exec` also as a shell command: `cat .env`, an
`.env` path under any key, `printenv`. A prompt that contains a vault value is blocked. MCP tools
pass; a payload that does not fit the shape is blocked.

Install: run `smith init --yes` in the repository (detected by `.devin/`, `.windsurf/` or
`.windsurfrules`). `smith init` does not edit the user-level `~/.config/devin/` files.

Gaps, stated honestly:
- Hooks do not load while the workspace is in Restricted Mode.
- Devin also loads `.claude/settings.json` hooks; Claude Code's matcher names its own tools, so
  those do not fire for Devin's `exec` and `read`. The `.devin` hook is what protects Devin.
- No remote Hub MCP entry (`smith doctor` prints `hub.mcp: unsupported`).
