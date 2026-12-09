---
description: Every smith command, what it does, and the options every command takes.
nav: smith CLI
---

# smith CLI

`smith` is the Locksmith command line. `smith <command> --help` shows every option of a command.

## Options for every command

| Option | Meaning |
|---|---|
| `--json` | Print exactly one JSON document on stdout. |
| `--version` | Print version information. |
| `--passphrase-stdin` | Read the passphrase from the first line of stdin instead of asking (not allowed for `reveal`). |

## Set up

| Command | What it does |
|---|---|
| `smith init` | Set up this repository: binding, `.env` import, `.gitignore`, pre-commit scanner, agent hooks. `--dry-run` prints the plan, `--yes` applies it without asking, `--binding-only` writes only `.locksmith.toml`. |
| `smith doctor` | Check that Locksmith is healthy on this machine. |
| `smith daemon` | Manage the background daemon, `locksmithd` (for example start it at login). |
| `smith completions <shell>` | Print a shell completion script. |
| `smith self update` | Install the latest verified release (`--check` only checks). |

## Secrets

| Command | What it does |
|---|---|
| `smith vault` | Manage the local vault. |
| `smith run -- <cmd>` | Run a command with project secrets in its environment; output is redacted. |
| `smith env-template` | Print `KEY=` lines (names only) for the bound or selected keys. |
| `smith scan` | Scan files for vault secrets and well-known key formats (names only, never values). |

## Sessions

| Command | What it does |
|---|---|
| `smith session start -- <agent>` | Unlock once, run an agent, and let it act for a while. |
| `smith status` | Show the daemon's lock state and active sessions. |
| `smith revoke <id>` / `--all` | Revoke a session, or all of them; effective at once. |
| `smith lock` | Lock the vault now. |

## Relays

| Command | What it does |
|---|---|
| `smith token issue / ls / revoke` | Opaque `lsk_` tokens for the HTTP relay. |
| `smith http status / providers / ca` | The relay's state, the provider catalog, and the opt-in local CA for explicit-proxy mode. |
| `smith git setup / status / teardown` | Route Git for private hosts through Locksmith. |
| `smith gh -- <args>` | Run the GitHub CLI with a token only it sees; output is redacted. |
| `smith db connect <name>` | A password-less local database endpoint, or the hosted gateway's Postgres listener with `--gateway`. |
| `smith aws creds / setup / credential-process / teardown` | Short-lived AWS credentials, and a keyless AWS CLI profile. |

## Gateway

| Command | What it does |
|---|---|
| `smith login --agent` | Sign in as an agent with an enrollment secret, for a short-lived gateway token. |
| `smith login --workload github\|kubernetes` | Sign in as a CI or cluster workload with no stored secret. |
| `smith login --user` | Sign in as a user in a browser (device grant); the token is kept in the OS keystore. |
| `smith grants` | List the secrets this agent may use (names and hosts, never values). |
| `smith relay <url>` | Call an upstream through the gateway, which attaches the granted secret; output is redacted. |
| `smith mcp bridge <name>` | Serve a gateway-held MCP server over stdio, so the agent's MCP file holds no credential. |

## Agents and audit

| Command | What it does |
|---|---|
| `smith hook <agent> <event>` | The entry point agent hooks call (reads the hook's JSON on stdin). |
| `smith audit ls` | List recent audit events (identifiers only, never values). |
| `smith audit verify` | Check the audit chain; `--full` also re-derives every MAC from the recovery phrase. |
