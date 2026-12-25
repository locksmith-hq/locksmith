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

## When something does not work

- `LOCKSMITH_LOG=debug smith <command>` prints a line on stderr for each call to the server or gateway: its status,
  how long it took and the `request_id` to search for in the server's log.
- `locksmithd`, started by smith, writes `locksmithd.log` in Locksmith's configuration folder: when it locked or
  unlocked, and which request it refused and by which rule. Started with `LOCKSMITH_LOG=debug`, it also lists the
  requests it allowed. The file starts empty each time.

Neither prints a secret, a key's name, a header, a body or an address.

## Set up

| Command | What it does |
|---|---|
| `smith init` | Set up this repository: binding, `.env` import, `.gitignore`, pre-commit scanner, agent hooks. A `.env` goes to the workspace you are signed in to (`smith login --user`), and its keys go into the binding, so `smith run --server` uses them. Without a sign-in the file stays. `--org` names the workspace when you are in more than one. `--dry-run` prints the plan, `--yes` applies it without asking, `--binding-only` writes only `.locksmith.toml`. |
| `smith doctor` | Check that Locksmith is healthy on this machine. |
| `smith support-bundle` | Write a `.tar.gz` on this machine for a support request: recent logs (`--server <url>` reads them through the export API as an owner or admin signed in to that same server with `smith login --user --control-plane-url <url>`; the stored sign-in is never sent to any other address; `--log-dir` reads the server's log files), the `smith doctor` report, versions, and settings (`--env-file` adds a `.env`) with every secret removed. `--since 24h` sets how far back logs go. A `manifest.json` lists every file and how many values the bundle's own scan redacted. Nothing is uploaded: look through it, then send it yourself. |
| `smith daemon install / uninstall / status` | Start the background daemon, `locksmithd`, at login, or stop that, or show whether it runs. smith also starts it when a command needs it. |
| `smith completions <shell>` | Print a shell completion script. |
| `smith self update` | Install the latest verified release (`--check` only checks). |

## Secrets

| Command | What it does |
|---|---|
| `smith vault init / passwd / recover / recovery rotate` | Create the local vault, change its passphrase, or get back in with the recovery phrase. |
| `smith vault move` | Move every secret of the local vault to a workspace, after `smith login --user`. See [Move the local vault to a workspace](#move-the-local-vault-to-a-workspace). |
| `smith project add / ls / rm` | Manage the vault's projects. |
| `smith env add / ls / rm` | Manage a project's environments (`--project`). `rm` removes the environment's secrets too. |
| `smith add <name>` | Store a secret: the value comes from a prompt, `--stdin` or `--from-file`, never an argument. |
| `smith ls`, `smith history <name>` | List secrets, or the versions of one (names and times only). |
| `smith rm <name>` | Remove a secret and all its versions. |
| `smith reveal <name>` | Copy a value to the clipboard. Refused to an AI agent, and without a terminal. |
| `smith export --out <file>` | Write a project's secrets to a new file only you can read (`--format env` or `json`). |
| `smith export --workspace --out <file>` | Write every value of your workspace to a new file only you can read, after you approve it in the console. See [Export a workspace](#export-a-workspace). |
| `smith import dotenv <file>` | Move the values of a `.env` file to the workspace you are signed in to (`smith login --user`), each encrypted on this computer first. They go to `-p` and `-e`, else to the project and environment in `.locksmith.toml`. A name the workspace already has stays as it is, unless you give `--new-version`. The file is deleted only when the workspace has every value in it and you say yes or give `--yes`. After an interruption, or when a value waits for approval, run the same command again: it goes on where it was. `--dry-run` prints the plan. |
| `smith run -- <cmd>` | Run a command with project secrets in its environment; output is redacted. |
| `smith run --server -- <cmd>` | The same with secrets of a Locksmith server, for CI jobs and servers. `--files` gives files instead of values. |
| `smith env-template` | Print `KEY=` lines (names only) for the keys the binding lists, or for every key of the project and environment you name with `-p` and `-e`. |
| `smith scan` | Scan files for vault secrets, more than 700 key formats, and passwords and keys known only by the name beside them (names only, never values). |
| `smith scan --since <commit>` | Scan only what the commits after this one added, for a CI job. |
| `smith scan --history` | Scan what every commit added. A key that was removed later is still in the history, so replace it. |
| `smith scan --transcripts` | Scan what Claude Code and Codex wrote down of their sessions on this computer. A key an agent read or printed stays there. Nothing is sent. |
| `smith scan --job-logs <folder>` | Scan the logs of CI jobs, one `<job>.log` each. The `github-scan` action downloads them for you. |
| `smith scan --report <source>` | In a GitHub Actions job: also tell the workspace where keys were found, never the keys. |
| `smith scan --report <source> --seal-key <sha256>` | Also send the found keys sealed to the workspace's public key with this SHA-256, so its gateway can tell which stored secret each one is. When the server has another key, nothing is sent sealed. |
| `smith scan --confidence <level>` | Show findings from this level up: `high`, `medium` (the default) or `low`. |
| `smith scan --fail-on <level>` | Fail only on findings from this level up; less sure ones are shown all the same. |

How sure a finding is:

| Level | What it means |
|---|---|
| `high` | A format only that kind of key has, with its other half beside it when it needs one. |
| `medium` | A value that looks drawn at random beside a name that says it is a secret, or half of a credential. |
| `low` | Likely a sample: a weak password, or anything but a sure format in a test, an example or documentation. |

A token that carries its own checksum, such as GitHub's, is checked against it. Text in base64, as in a Kubernetes
secret, is decoded and read too. Nothing is sent to anyone to ask whether a key works.

A `.locksmithignore` file at the top of the repository names the places where a key format is expected, such as test
fixtures: one path per line, written as in `.gitignore`, and after it the rules it is for (none: every rule). It never
hides a value that is in the vault.

```text
tests/fixtures/
docs/**/*.md aws-access-key-id
```

### Move the local vault to a workspace

`smith vault move` sends the vault's secrets to the workspace you are signed in to, each encrypted on this computer to
the environment's public key before it leaves. Projects and environments keep their names and are made when the
workspace lacks them. Start with `--dry-run`: it prints the plan and changes nothing.

```sh
smith login --user
smith vault move --dry-run
smith vault move
```

- A secret name is written with capitals, digits and underscores in a workspace, so `db.password` moves as
  `DB_PASSWORD`. The plan shows every name that changes.
- A secret the workspace already has stays as it is there. `--new-version` saves the vault's value as its next version.
- Only current versions move. Older ones stay in the vault, and are deleted with it when you delete it.
- A move that stops halfway goes on when you run it again. Nothing is saved twice.
- `-p` and `-e` move one project or environment; `--to-project` and `--to-env` give it another place.
- The vault is deleted only after the workspace confirms every secret, and only when you say yes or give
  `--delete-vault`. Its audit log is kept in a file, with the hashes that show whether a line was changed.

### Export a workspace

`smith export --workspace` writes the value of every secret in the workspace to one file, so you can always leave with
what is yours. It works on every plan, also while the workspace is on hold. Owners and admins can use it.

```sh
smith login --user
smith export --workspace --out secrets.json
```

1. The command prints an address and a code, then waits up to 10 minutes.
2. Open the address, check that the page shows the same code, and choose **Approve export**. The console asks for a
   two-factor authentication (2FA) code unless you entered one in the last 10 minutes. Only the user who ran the command
   can approve it, and only in the console.
3. The command reads the values and writes the file. Each value is sealed to a key that exists only in the command's
   memory, so the server's API never sees it.

- The file is JSON, by project, environment and name. `--format env` writes `NAME=value` lines instead, with a heading
  for each environment. A value that is not text is written in base64.
- Only the newest version of each secret is in it. Dynamic secrets and cloud roles hold no value, so the command lists
  them instead.
- The audit log names the export, who approved it, and each secret that left.
- The file is readable by every program that runs as you, an AI agent included. Delete it as soon as you have used it.
- On a self-hosted server that sends no email, a user with no authenticator app has no 2FA code to enter, so the
  console asks for none. Add an authenticator app to have it asked.

## Sessions

| Command | What it does |
|---|---|
| `smith session start -- <agent>` | Unlock once, run an agent, and let it act for a while. |
| `smith status` | Show the daemon's lock state and active sessions. |
| `smith revoke <id>` / `--all` | Revoke a session of this machine, or all of them; effective at once. For an agent's gateway session, use `smith server revoke`. |
| `smith lock` | Lock the vault now. |

## Relays

| Command | What it does |
|---|---|
| `smith token issue / ls / revoke` | Opaque `lsk_` tokens for the HTTP relay. |
| `smith http status / providers / ca` | The relay's state, the provider catalog, and the opt-in local CA for explicit-proxy mode. |
| `smith git setup / status / teardown` | Route Git for private hosts through Locksmith. |
| `smith gh -- <args>` | Run the GitHub CLI with a token only it sees; output is redacted. |
| `smith db connect <name>` | A password-less local database endpoint, or a database behind the gateway with `--gateway`. |
| `smith aws creds / setup / credential-process / teardown` | Short-lived AWS credentials, and a keyless AWS CLI profile. |
| `smith gcp run -- <cmd>` | Runs a command with a short-lived Google Cloud token from the gateway. |

## Gateway

| Command | What it does |
|---|---|
| `smith login --agent` | Sign in as an agent with an enrollment secret, for a short-lived gateway token. |
| `smith login --workload github\|kubernetes` | Sign in as a CI or cluster workload with no stored secret. |
| `smith login --user` | Sign in as a user in a browser (device grant); the token is kept in the OS keystore. See [Sign in as a user](#sign-in-as-a-user). |
| `smith whoami` | Show the user and the agent this machine is signed in as. Exit code 5 when no sign-in works. |
| `smith logout` | Forget the user and the agent sign-in on this machine, and end the user's at the sign-in service (`--user` or `--agent` for only one). |
| `smith grants` | List the secrets this agent may use (names and hosts, never values). |
| `smith relay <url>` | Call an upstream through the gateway, which attaches the granted secret; output is redacted. |
| `smith ssh list` | List the SSH servers this agent may log in to. |
| `smith ssh connect <server> [-- <cmd>]` | Log in to a server, or run one command there. See [SSH servers](../agent-gateway/ssh.md). |
| `smith ssh run -- <cmd>` | Run a command whose own `ssh`, `scp`, `sftp` and Git log in to those servers. |
| `smith kms <operation> <key>` | Encrypt, decrypt, sign, verify or MAC with a Locksmith key (`kms_…`) the agent was given; the key never leaves Locksmith. See [Keys (KMS)](../self-hosting/kms.md#use-a-key-from-an-agent). |
| `smith mcp bridge <name>` | Serve a gateway-held MCP server over stdio, so the agent's MCP file holds no credential. |

## Server workspace

These work on a workspace of a Locksmith server, as the user signed in with `smith login --user`, or with an
[API key](api-keys.md) in `LOCKSMITH_API_KEY` and the server's address in `LOCKSMITH_CONTROL_PLANE_URL`. They show names,
ids and times, never a secret's value.

| Command | What it does |
|---|---|
| `smith server projects` | List the workspace's projects. |
| `smith server envs <project>` | List a project's environments. |
| `smith server secrets <project>` | List a project's secrets and how many versions each has; `--env` for one environment. |
| `smith server sessions` | List the live agent sessions; `--all` adds the ones that expired or were revoked in the last day. |
| `smith server revoke <id>` / `--all` | Revoke one agent session, or every live one in the workspace (asks first, or `--yes`). |

Give a project or an environment by name or id. In more than one workspace, name one with `--org org_…`. A key has
one workspace, so it takes no `--org`.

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
| `LOCKSMITH_ENROLLMENT_SECRET` | | For `--agent`: the enrollment secret, in place of standard input. While it is set, smith also renews an expired agent token by itself. It is never stored. |
| `SMITH_OIDC_ISSUER` | `--issuer` | For `--user`: the sign-in issuer. Unset, smith asks the server for it. |
| `SMITH_OIDC_CLIENT_ID` | `--client-id` | For `--user`: the sign-in client. On a self-hosted install it is `smith-cli`, the default. |

## Sign in as a user

`smith login --user` signs you in as yourself; `smith server` and `smith support-bundle --server` use it. It
prints a code and an address; open the address in any browser, sign in as you do to the console, and enter the code.
smith renews the sign-in by itself until the sign-in service ends it or you run `smith logout`.

On a self-hosted install, point smith at your server:

```sh
export LOCKSMITH_CONTROL_PLANE_URL=https://locksmith.example.com
smith login --user
```

smith reads the sign-in issuer from the server, and the issuer must offer the OAuth device sign-in. To give it yourself, set the issuer and the client: on a self-hosted
install the issuer is `LOCKSMITH_AUTH_URL` followed by `/realms/locksmith`.

```sh
smith login --user --issuer https://auth.example.com/realms/locksmith --client-id smith-cli
```

> [!SELF-HOSTED]
> smith 0.1.0-beta.7 and earlier cannot sign in to a self-hosted install as a user. Update smith with
> `smith self update`.
