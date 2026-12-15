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
| `smith support-bundle` | Write a `.tar.gz` on this machine for a support request: recent logs (`--server <url>` reads them through the export API as an owner or admin signed in to that same server with `smith login --user --control-plane-url <url>`; the stored sign-in is never sent to any other address; `--log-dir` reads the server's log files), the `smith doctor` report, versions, and settings (`--env-file` adds a `.env`) with every secret removed. `--since 24h` sets how far back logs go. A `manifest.json` lists every file and how many values the bundle's own scan redacted. Nothing is uploaded: look through it, then send it yourself. |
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
| `smith login --user` | Sign in as a user in a browser (device grant); the token is kept in the OS keystore. See [Sign in as a user](#sign-in-as-a-user). |
| `smith grants` | List the secrets this agent may use (names and hosts, never values). |
| `smith relay <url>` | Call an upstream through the gateway, which attaches the granted secret; output is redacted. |
| `smith kms <operation> <key>` | Encrypt, decrypt, sign, verify or MAC with a Locksmith key (`kms_…`) the agent was given; the key never leaves Locksmith. See [Keys (KMS)](../self-hosting/kms.md#use-a-key-from-an-agent). |
| `smith mcp bridge <name>` | Serve a gateway-held MCP server over stdio, so the agent's MCP file holds no credential. |

## Agents and audit

| Command | What it does |
|---|---|
| `smith hook <agent> <event>` | The entry point agent hooks call (reads the hook's JSON on stdin). |
| `smith audit ls` | List recent audit events (identifiers only, never values). |
| `smith audit verify` | Check the audit chain; `--full` also re-derives every MAC from the recovery phrase. |

## Where smith connects

`smith login` reads these from the environment, or from the option of the same name:

| Variable | Option | Meaning |
|---|---|---|
| `LOCKSMITH_CONTROL_PLANE_URL` | `--control-plane-url` | The server: the address you open the console at (`LOCKSMITH_URL` on a self-hosted install). `https`, or `http` on loopback only. For `--agent`, `--workload` and `--user`. |
| `LOCKSMITH_GATEWAY_URL` | `--gateway-url` | The gateway (`LOCKSMITH_GATEWAY_URL` on a self-hosted install). For `--agent` and `--workload`. |
| `SMITH_OIDC_ISSUER` | `--issuer` | For `--user`: the sign-in issuer. Unset, smith asks the server for it. |
| `SMITH_OIDC_CLIENT_ID` | `--client-id` | For `--user`: the sign-in client. On a self-hosted install it is `smith-cli`, the default. |

## Sign in as a user

`smith login --user` signs you in as yourself, so you can connect your own agents from the command line. It prints a
code and an address; open the address in any browser, sign in as you do to the console, and enter the code.

On a self-hosted install, point smith at your server:

```sh
export LOCKSMITH_CONTROL_PLANE_URL=https://locksmith.example.com
smith login --user
```

smith reads the sign-in issuer from the server. To give it yourself, set the issuer and the client: on a self-hosted
install the issuer is `LOCKSMITH_AUTH_URL` followed by `/realms/locksmith`.

```sh
smith login --user --issuer https://auth.example.com/realms/locksmith --client-id smith-cli
```

> [!SELF-HOSTED]
> smith 0.1.0-beta.7 and earlier cannot sign in to a self-hosted install as a user. Update smith with
> `smith self update`.
