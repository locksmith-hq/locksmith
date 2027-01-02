# Google Antigravity

For the Antigravity app, its IDE and the `agy` command line, which read the same files. `hooks.json` holds a set of hooks
named `locksmith` with the `PreToolUse` and `PreInvocation` command hooks, and `mcp_config.json` the MCP entry (both
generated from `crates/ls-agents`). `smith init` merges them into `.agents/hooks.json` and `.agents/mcp_config.json`; other
sets, hooks and servers are kept.

**Protection: prevention, on your own computer.** Tried with `agy` 1.6.7 on Linux on 2027-01-02, with a stand-in for the
model: without the hooks the value in a `.env` file reached the model by reading the file, by `cat` and from a workflow;
with them it did not. The app, the IDE, macOS and Windows were not tried.

What is checked: commands (`run_command`, and what is typed into one that runs), files that are read, written or
edited, searches, the code of a workflow, resources that are files, and what is given to MCP tools. The names
that the tools had before are known too. A prompt that contains a vault value stops before the model gets it. Antigravity keeps it and
sends it with the next prompt, so that conversation stays stopped: start a new one.

Antigravity lets a tool run after every exit code but 0, after a timeout and after an answer it cannot read. So every
refusal is an answer with exit code 0: also for an input that cannot be read, and when `smith` is missing.

Install: run `smith init --yes` in the repository (detected by `.agent/`, `GEMINI.md`, or `hooks.json`,
`mcp_config.json` or `environment.json` in `.agents/`). For every project, the files are `hooks.json` and
`mcp_config.json` in `~/.gemini/config/`; `smith init` does not edit those.

Gaps, stated honestly:
- **Remote Agents (Antigravity's cloud) are not protected by this.** Others report that no hook runs there, because the
  agent works from outside the machine.
- A hook that does not answer within 10 seconds lets the tool run. `smith hook` decides before that.
- What is written into a file is not checked, only which file it is.
- A workflow kept in a file is not read: only its path is judged, as for any script that an agent starts.
- No remote Hub MCP entry (`smith doctor` prints `hub.mcp: unsupported`).
