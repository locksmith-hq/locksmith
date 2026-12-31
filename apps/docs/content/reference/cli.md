---
description: Every smith command, what it does, and the options every command takes.
nav: smith CLI
---

# smith CLI

`smith` is the Locksmith command line. This page has every command and the options you need most;
`smith <command> --help` shows them all. What came after release 0.1.1 is marked "from 0.2.0", once in each section.

## Options for every command

| Option | Meaning |
|---|---|
| `--json` | Print exactly one JSON document on stdout. |
| `--version`, `-V` | Print version information. |
| `--passphrase-stdin` | Read the passphrase from the first line of stdin instead of asking (not allowed for `reveal`). |

Commands that work on the local vault take `-p, --project` and `-e, --env`. Without them they use the project `default`
and the environment `development`; `smith run` and `smith session start` look in `.locksmith.toml` first, and
`smith ls` lists the whole vault.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Done. |
| `1` | It failed, or `smith scan` found something. |
| `2` | The command line or a setting is wrong. |
| `3` | Refused: you or this agent may not do it, or you did not confirm. |
| `4` | The vault is locked, or there is no session. |
| `5` | Not found, or `smith whoami` found no working sign-in. |

A command that runs another one, such as `smith run` or `smith session start`, ends with that command's own code.

## When something does not work

From 0.2.0:

- `LOCKSMITH_LOG=debug smith <command>` prints a line on stderr for each call an agent or a job makes to the server or
  gateway (`smith login --agent`, `smith grants`, `smith relay` and the like): its status, how long it took and the
  `request_id` to search for in the server's log.
- `locksmithd`, started by smith, writes `locksmithd.log` in Locksmith's configuration folder (`~/Library/Application
  Support/Locksmith` on macOS, `~/.config/locksmith` on Linux): when it locked or unlocked, and which request it refused
  and by which rule. Started with `LOCKSMITH_LOG=debug`, it also lists the requests it allowed. The file starts empty
  each time.

Neither prints a secret, a key's name, a header, a body or an address.

## Set up

| Command | What it does |
|---|---|
| `smith init` | Set up this repository: binding, `.env` import, `.gitignore`, pre-commit scanner, agent hooks. A `.env` goes to the workspace you are signed in to (`smith login --user`), and its keys go into the binding, so `smith run --server` uses them. Without a sign-in the file stays. `--org` names the workspace when you are in more than one. `--dry-run` prints the plan, `--yes` applies it without asking, `--binding-only` writes only `.locksmith.toml`. `--hub <url>` also adds the server's remote MCP server for the agents that support it. `--mcp-gateway`, after `smith login --agent`, replaces the MCP entries the gateway serves with [`smith mcp bridge`](#gateway), which holds no credential. |
| `smith doctor` | Check that Locksmith is healthy on this machine. |
| `smith support-bundle` | Write a `.tar.gz` on this machine for a support request: recent logs (`--server <url>` reads them through the export API as an owner or admin signed in to that same server with `smith login --user --control-plane-url <url>`; the stored sign-in is never sent to any other address; `--log-dir` reads the server's log files), the `smith doctor` report, versions, and settings (`--env-file` adds a `.env`) with every secret removed. `--since` sets how far back logs go (`24h` unless you say otherwise), `--org` names the workspace and `--out` the file. A `manifest.json` lists every file and how many values the bundle's own scan redacted. Nothing is uploaded: look through it, then send it yourself. |
| `smith daemon install / uninstall / status` | Start the background daemon, `locksmithd`, at login; stop it, now and at login; or show whether it runs. smith also starts it when a command needs it. |
| `smith completions <shell>` | Print a completion script for `bash`, `elvish`, `fish`, `powershell` or `zsh`. |
| `smith self update` | Install the latest verified release (`--check` only checks). |

`smith support-bundle` and `smith init --org` are there from 0.2.0. In 0.1.1, `smith init` moves the `.env` into the local
vault instead of a workspace.

## Secrets

| Command | What it does |
|---|---|
| `smith vault init / passwd / recover / recovery rotate` | Create the local vault, change its passphrase, get back in with the recovery phrase, or replace that phrase. |
| `smith vault move` | Move every secret of the local vault to a workspace, after `smith login --user`. See [Move the local vault to a workspace](#move-the-local-vault-to-a-workspace). |
| `smith project add / ls / rm` | Manage the vault's projects. A new one has the environment `development`. `rm` removes its secrets too, and asks first unless you give `--yes`. |
| `smith env add / ls / rm` | Manage a project's environments (`--project`). `rm` removes the environment's secrets too, and asks first unless you give `--yes`. |
| `smith add <name>` | Store a secret: the value comes from a prompt, `--stdin` or `--from-file`, never an argument. |
| `smith ls`, `smith history <name>` | List secrets, or the versions of one (names and times only). |
| `smith rm <name>` | Remove a secret and all its versions. It does not ask. |
| `smith reveal <name>` | Copy a value to the clipboard for 30 seconds, or show it on the terminal with `--print`. Refused to an AI agent, and without a terminal. |
| `smith export --out <file>` | Write a project's secrets to a new file only you can read (`--format env`, the default, or `json`). `-e` takes one environment, otherwise all of them. Without `--out` it prints them, only on a terminal. |
| `smith export --workspace --out <file>` | Write every value of your workspace to a new file only you can read, after you approve it in the console. See [Export a workspace](#export-a-workspace). |
| `smith import dotenv <file>` | Move the values of a `.env` file to the workspace you are signed in to (`smith login --user`), each encrypted on this computer first. They go to `-p` and `-e`, else to the project and environment in `.locksmith.toml`. A name the workspace already has stays as it is, unless you give `--new-version`. The file is deleted only when the workspace has every value in it and you say yes or give `--yes`; `--keep` keeps it without asking. After an interruption, or when a value waits for approval, run the same command again: it goes on where it was. `--dry-run` prints the plan. |
| `smith run -- <cmd>` | Run a command with project secrets in its environment; output is redacted. The binding's `keys` say which, or `--only KEY1,KEY2`. Without a binding it asks before it gives all of them, unless you say `--yes`. `--aws <profile>` gives dummy AWS credentials and signs the calls itself, and `--explain` prints the security model. See [Run with secrets](../secrets/run-with-secrets.md). |
| `smith run --server -- <cmd>` | The same with secrets of a Locksmith server. In your terminal the command gets a placeholder and a local address for each secret, never a value (`--org` names the workspace). A CI job or a server signs in as a service account, with `--trust` or an API key, and gets the values; `--files` gives files instead. |
| `smith env-template` | Print `KEY=` lines (names only) for the keys the binding lists, or for every key of the project and environment you name with `-p` and `-e`. |
| `smith scan` | Scan files for vault secrets, more than 700 key formats, and passwords and keys known only by the name beside them (names only, never values). Give a file or folder, or it scans the current one. `--no-vault` leaves the vault closed. |
| `smith scan --staged` | Scan the files staged for commit. The pre-commit hook of `smith init` runs this. |
| `smith scan --since <commit>` | Scan only what the commits after this one added, for a CI job. |
| `smith scan --history` | Scan what every commit added. A key that was removed later is still in the history, so replace it. |
| `smith scan --transcripts` | Scan what Claude Code and Codex wrote down of their sessions on this computer. A key an agent read or printed stays there. Nothing is sent. |
| `smith scan --job-logs <folder>` | Scan the logs of CI jobs, one `<job>.log` each. The `github-scan` action downloads them for you. |
| `smith scan --report <source>` | In a GitHub Actions job: also tell the workspace where keys were found, never the keys. Needs the server's address (`--control-plane-url`). See [Secret scanning](../secrets/secret-scanning.md). |
| `smith scan --report <source> --seal-key <sha256>` | Also send the found keys sealed to the workspace's public key with this SHA-256, so its gateway can tell which stored secret each one is. When the server has another key, nothing is sent sealed. |
| `smith scan --confidence <level>` | Show findings from this level up: `high`, `medium` (the default) or `low`. |
| `smith scan --fail-on <level>` | Fail only on findings from this level up; less sure ones are shown all the same. |

From 0.2.0: `smith vault move`, `smith env rm`, `smith export --workspace`, `smith run --server`, and in `smith scan`
everything but `--staged`, `--no-vault` and a path. In 0.1.1, `smith import dotenv` moves the file into the local vault,
and `smith scan` knows fewer key formats.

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
- `-p` and `-e` move one project or environment; `--to-project` and `--to-env` give it another place. `--org` names the
  workspace when you are in more than one, and `--yes` moves without asking.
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

- In more than one workspace, name one with `--org`.
- The file is JSON, by project, environment and name. `--format env` writes `NAME=value` lines instead, with a heading
  for each environment. A value that is not text is written in base64.
- Only the newest version of each secret is in it. Dynamic secrets and cloud roles hold no value, so the command lists
  them instead.
- The audit log names the export, who approved it, and each secret that left.
- The file is readable by every program that runs as you, an AI agent included. Delete it as soon as you have used it.
- On a self-hosted server that sends no email, a user with no authenticator app has no 2FA code to enter, so the
  console asks for none. Add an authenticator app to have it asked.

## Sessions

Sessions and the relays on your machine run in `locksmithd`, which is in the releases from 0.2.0.

| Command | What it does |
|---|---|
| `smith session start -- <agent>` | Unlock once, run an agent, and let it act for a while: `--ttl` says how long (`8h` unless you say otherwise) and `--scope` what it may do (`run`, `git`, `http`, `db`, `aws`; all of them by default). See [Sessions](../agent-gateway/sessions.md). |
| `smith status` | Show the daemon's lock state and active sessions. |
| `smith revoke <id>` / `--all` | Revoke a session of this machine, or all of them; effective at once. For an agent's gateway session, use `smith server revoke`. |
| `smith lock` | Lock the vault now. |

## Relays

| Command | What it does |
|---|---|
| `smith token issue / ls / revoke` | Opaque `lsk_` tokens for the [HTTP relay](../agent-gateway/http-relay.md). `issue <KEY>` takes `--host` and `--placement`, or `--provider`; `revoke` takes a token or `--all`. |
| `smith http status / providers` | The relay's state, and the provider catalog. |
| `smith http ca install / uninstall / status` | The opt-in local CA for explicit-proxy mode. |
| `smith git setup / status / teardown` | Route Git for private hosts through Locksmith, for this repository (`--repo`) or all of yours (`--global`). `--host` adds a host, and `--gateway <url>` goes through the gateway instead of this machine. |
| `smith gh -- <args>` | Run the GitHub CLI with a token only it sees; output is redacted. |
| `smith db connect <name>` | A password-less local database endpoint, or a database behind the gateway with `--gateway`. Add `-- <cmd>` to run a command with the connection set. |
| `smith aws creds --contained -- <cmd>` | Run a command with short-lived AWS credentials. |
| `smith aws setup / teardown` | Add or remove a keyless AWS CLI profile (`locksmith`, or `--profile`). It gets its credentials from `smith aws credential-process`. |
| `smith gcp run -- <cmd>` | Run a command with short-lived Google Cloud credentials from the gateway. `--secret-id` names the cloud role when the agent has more than one. From 0.2.0. |

Examples of each: [Git, databases and AWS](../agent-gateway/git-databases-and-aws.md).

## Gateway

| Command | What it does |
|---|---|
| `smith login --agent` | Sign in as an agent with its access key (the enrollment secret), for a short-lived gateway token. |
| `smith login --workload github\|kubernetes` | Sign in as a CI or cluster workload with no stored secret. `--policy` names the trust policy. See [Workload identity](../agent-gateway/workload-identity.md). |
| `smith login --user` | Sign in as a user in a browser (device grant); the token is kept in the OS keystore. See [Sign in as a user](#sign-in-as-a-user). |
| `smith whoami` | Show the user and the agent this machine is signed in as. Exit code 5 when no sign-in works. |
| `smith logout` | Forget the user and the agent sign-in on this machine, and end the user's at the sign-in service (`--user` or `--agent` for only one). |
| `smith grants` | List the secrets this agent may use (names and hosts, never values). |
| `smith relay --secret-id <key> <url>` | Call an upstream through the gateway, which attaches the granted secret (by its name or id); output is redacted. `-X`, `-H` and `--data` or `--data-stdin` set the request, and `--version` picks an older version of the secret. |
| `smith ssh list` | List the SSH servers this agent may log in to. |
| `smith ssh connect <server> [-- <cmd>]` | Log in to a server, or run one command there. See [SSH servers](../agent-gateway/ssh.md). |
| `smith ssh run -- <cmd>` | Run a command whose own `ssh`, `scp`, `sftp` and Git log in to those servers. |
| `smith kms <operation> <key>` | Run `encrypt`, `decrypt`, `re_encrypt`, `generate_data_key`, `sign`, `verify`, `generate_mac` or `verify_mac` with a Locksmith key (`kms_…`) the agent was given; the key never leaves Locksmith. See [Keys (KMS)](../self-hosting/kms.md#use-a-key-from-an-agent). |
| `smith mcp bridge <name>` | Serve a gateway-held MCP server over stdio, so the agent's MCP file holds no credential. |

From 0.2.0: `smith whoami`, `smith logout` and `smith ssh`.

## Server workspace

From 0.2.0. These work on a workspace of a Locksmith server, as the user signed in with `smith login --user`, or with an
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
| `smith audit ls` | List recent audit events (identifiers only, never values): the last 50, or `--limit`. |
| `smith audit verify` | Check the audit chain; `--full` also re-derives every MAC from the recovery phrase. |

## Where smith connects

`smith login` reads these from the environment, or from the option beside them:

| Variable | Option | Meaning |
|---|---|---|
| `LOCKSMITH_CONTROL_PLANE_URL` | `--control-plane-url` | The server: the address you open the console at (`LOCKSMITH_URL` on a self-hosted install). `https`, or `http` on loopback only. For `--agent`, `--workload` and `--user`, and for `smith run --server`, `smith scan --report` and `smith server` with an API key. |
| `LOCKSMITH_GATEWAY_URL` | `--gateway-url` | The gateway (`LOCKSMITH_GATEWAY_URL` on a self-hosted install). For `--agent` and `--workload`. |
| `LOCKSMITH_ENROLLMENT_SECRET` | | For `--agent`: the enrollment secret, in place of standard input. While it is set, smith also renews an expired agent token by itself. It is never stored. |
| `LOCKSMITH_WORKLOAD_POLICY` | `--policy` | For `--workload`: the trust policy's handle (`lsw_...`, not a secret). |
| `LOCKSMITH_WORKLOAD_AUDIENCE` | `--audience` | For `--workload`: the audience of the platform's token. Unset, the server's address. |
| `LOCKSMITH_WORKLOAD_TOKEN_FILE` | `--token-file` | For `--workload kubernetes`: the file with the pod's token. |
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

smith reads the sign-in issuer from the server, and the issuer must offer the OAuth device sign-in. To give it yourself,
set the issuer and the client: on a self-hosted install the issuer is `LOCKSMITH_AUTH_URL` followed by
`/realms/locksmith`.

```sh
smith login --user --issuer https://auth.example.com/realms/locksmith --client-id smith-cli
```

> [!SELF-HOSTED]
> smith 0.1.0-beta.7 and earlier cannot sign in to a self-hosted install as a user. Update smith with
> `smith self update`.
