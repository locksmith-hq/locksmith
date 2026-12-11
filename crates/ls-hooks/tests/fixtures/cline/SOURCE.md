# Cline fixtures

Derived from the documented hook schema and source, NOT recorded from a running agent. Sources:
https://raw.githubusercontent.com/cline/cline/main/.clinerules/hooks/README.md and
`apps/vscode/src/sdk/hooks-adapter.ts` (v4.1.27), checked 2026-11-21 (issue #580). The `command`
and `path` parameter keys are assumed (likely, not seen in source); `sdk-run-commands-deny` covers
the SDK/CLI runner shape. Replace with recordings when an agent is available. Canary strings only.

`cli3-*` are recorded from Cline CLI 3.0.76 (`npm i cline`, 2026-12-11) with a scripted model: that
version sends both `preToolUse` (stringified `parameters`) and `tool_call` (typed `input`) for the same
tool, and its tools are `run_commands`, `read_files` (`files: [{path, start_line?, end_line?}]`), `editor`
(`path`, `old_text`, `new_text`, `insert_line?`) and `submit_and_exit`. Only the paths were replaced by
`__CWD__` and the ids shortened.

`search_files` keys are an allowlist (`path`, `regex`, `file_pattern`); any other key cancels
(`search-wrong-path-key`, `search-wrong-glob-key`).

Bounded P3-2 rule (design.md row 7): a tool event whose name or input is not under the expected
keys denies (`*-shape-mismatch-*`), and every string in a known tool's input except its content
keys is checked against the protected-path policy (`*-decoy-key-*`).
