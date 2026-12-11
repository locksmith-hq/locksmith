# Kiro

`hooks/locksmith.json` is a Kiro `PreToolUse` command hook and `settings/mcp.json` the MCP entry
(both generated from `crates/smith-cli/src/agents.rs`; `smith init` writes `.kiro/hooks/locksmith.json`,
keeps every other hook in the file, and merges the `locksmith` server into `.kiro/settings/mcp.json`).

**Protection: unknown, not protected by a preventing hook.** Kiro documents a blocking project
`PreToolUse` hook: a command that exits non-zero blocks the tool call and its stderr goes to the
agent. `smith hook kiro PreToolUse` exits 2 with the reason on stderr to deny, and the wrapper does
the same when `smith` is missing. `smith doctor` still labels it unknown because the stdin payload
is documented only for MCP tools and `read_file`, not recorded from a running Kiro
(`crates/ls-hooks/tests/fixtures/kiro/SOURCE.md`).

What is checked: Kiro's built-in tools (https://kiro.dev/docs/tools/, V3 IDs and 2.x aliases):
`read_file` by its documented `path`, and `fs_read`, `list_directory`, `file_search`, `grep_search`,
`fs_write`, `fs_append`, `str_replace`, `delete_file` and the shell tools `execute_bash`, `shell`
and `execute_cmd`, whose argument names are not documented: every string in their input is judged
as a path or glob, and in a shell tool also as a command (`cat .env`, `printenv`). MCP tools pass;
a payload that does not fit the documented shape is blocked.

Install: run `smith init --yes` in the repository. `smith init` does not edit the user-level
`~/.kiro/settings/mcp.json` or `~/.kiro/hooks/`.

Gaps, stated honestly:
- The built-in tools' argument names are not documented, so a string in a write tool's content
  that names a secret file is blocked too.
- The hook timeout is 10 s (Kiro's default is 60 s); `smith hook` blocks on its own after 7 s.
- Hooks apply in the IDE and the CLI, not in Kiro Web or Mobile.
- No remote Hub MCP entry (`smith doctor` prints `hub.mcp: unsupported`).
