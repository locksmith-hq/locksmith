<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/app-icon-dark.svg">
  <img src="docs/brand/app-icon-light.svg" alt="Locksmith logo" width="120" height="120">
</picture>

# Locksmith

### Give AI agents the power to act. Never the key.

**The open-source secrets platform and credential gateway built for AI coding agents.**<br>
Your agents call APIs, push to Git, query Postgres and use AWS, and not one credential ever enters their context.<br>
Sealed in your browser. Opened only at the gateway. Signed into a tamper-evident log. Post-quantum from end to end.

[![Release](https://img.shields.io/github/v/release/locksmith-hq/locksmith?include_prereleases&sort=semver&label=release)](https://github.com/locksmith-hq/locksmith/releases)
[![ci](https://github.com/locksmith-hq/locksmith/actions/workflows/ci.yml/badge.svg)](https://github.com/locksmith-hq/locksmith/actions/workflows/ci.yml)
[![adversarial](https://github.com/locksmith-hq/locksmith/actions/workflows/adversarial.yml/badge.svg)](https://github.com/locksmith-hq/locksmith/actions/workflows/adversarial.yml)
[![Post-quantum: ML-KEM + ML-DSA](https://img.shields.io/badge/post--quantum-ML--KEM%20%2B%20ML--DSA-7c3aed)](#post-quantum-today-not-someday)
[![Rust](https://img.shields.io/badge/built%20with-Rust-orange?logo=rust)](rust-toolchain.toml)
[![License: AGPL-3.0 / Apache-2.0](https://img.shields.io/badge/license-AGPL--3.0%20%2F%20Apache--2.0-blue)](#licences)

[**Website**](https://www.withlocksmith.com) · [**Docs**](https://docs.withlocksmith.com) · [Install](#install) · [Self-host](#self-host-with-docker-compose) · [Post-quantum](#post-quantum-today-not-someday) · [Features](#features) · [Docs](#documentation) · [Security](#security) · [Releases](https://github.com/locksmith-hq/locksmith/releases)

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/readme/hero-dark.svg">
  <img src="docs/readme/hero-light.svg" alt="An agent signs in to Locksmith, calls the Stripe API through the gateway without ever seeing the key, is blocked from reading .env, and is blocked from the console" width="860">
</picture>

</div>

### Get started in one line

```sh
curl -fsSL https://raw.githubusercontent.com/locksmith-hq/locksmith/main/install.sh | sh
```

That installs `smith`, the Locksmith command line, for macOS or Linux, after checking its SHA-256 and, when `minisign` is installed, the release signature. Then run `smith init` in a repository to protect the agents it uses, or [self-host the whole platform](#self-host-with-docker-compose) for your team with one Compose file.

## The problem

AI agents now write, ship and operate software, and every one of those actions needs a credential. So the agent asks for one, and the usual answer is to **hand it the real value**: read out of a secrets manager into its environment, or pasted into `.env`.

From that moment the secret is out of your control. The agent writes it to `.env`, a config file or a script so it can use it again. It lands in the model's context, where every later prompt and tool call can see it. It ends up in shell history, transcripts, logs, commits and the tools the agent calls. A single prompt injection in a web page, an issue or a dependency can talk the agent into printing it or sending it somewhere. And it stays valid until someone happens to notice.

Vaults keep secrets safe at rest. The moment an agent reads one, that protection is gone. Secrets managers were built for humans and servers that are trusted with the value. **Locksmith is built for the agent, which never should be.**

The fix is not a better place to store the key. It is never giving the agent the key at all.

## What makes Locksmith different

🔑 **Agents act, they never hold.** The agent asks; Locksmith signs, relays or injects the credential for it. The key never enters the agent's process, so there is nothing to leak, nothing to log and nothing to prompt-inject out of it.

🙈 **The server is blind.** Every value is sealed in your browser or on your machine before it is sent. The API and the database store ciphertext only. The gateway is the one place a key is opened, and only to make a call an agent was granted.

⚛️ **Post-quantum today, not someday.** Every key that protects a secret or proves an identity is hybrid post-quantum, built on the NIST standards ML-KEM and ML-DSA. Data harvested today stays sealed when quantum computers arrive. [More below.](#post-quantum-today-not-someday)

📜 **A log that cannot lie.** Every use of every secret lands in an append-only, hash-chained audit log with signed checkpoints. `smith audit verify` proves nothing was edited, reordered or removed.

🛑 **A kill switch in seconds.** Sessions are scoped, short-lived and revocable. Revoke one, revoke them all, or block every agent of a user, from the console or one command.

⚔️ **Attacked on every pull request.** Scripted extraction attempts hit the gateway on every change, live agents try to break it nightly, and a leak scan hunts every encoding of a canary secret through the database, logs, traces and transcripts.

🦀 **Built with Rust.** The API, the gateway, the server, the `smith` CLI, the local daemon and all the crypto are Rust, from end to end. Secrets live only in `secrecy`/`zeroize` types with no `Debug`, `Display` or `Clone`, and are wiped from memory when dropped.

🏠 **Yours to run.** Open source, self-hosted with one Docker Compose file, and never held hostage: on your own server, unlock, export, read and write never depend on a plan, a bill or a licence check.

## Post-quantum, today, not someday

Encrypted data can be recorded now and decrypted later, once a large quantum computer exists. Secrets live for years, so Locksmith protects them against that today. Every use is **hybrid**: a NIST post-quantum algorithm paired with a proven classical one, so an attacker has to break both.

| Where | Classical | Post-quantum | Combined as |
|---|---|---|---|
| TLS between every part | X25519 | ML-KEM-768 | `X25519MLKEM768`, offered first |
| Sealing secret values | X25519 | ML-KEM-768 | X-Wing |
| Share links | X25519 | ML-KEM-768 | X-Wing |
| Signatures on environment keys | Ed25519 | ML-DSA-65 | both signatures, both checked |
| Audit log checkpoints | Ed25519 | ML-DSA-65 | both signatures, both checked |
| Agent tokens | Ed25519 | ML-DSA-44 | composite `ML-DSA-44-Ed25519` |

ML-KEM is FIPS 203 and ML-DSA is FIPS 204. Values sealed before the switch are re-sealed to the hybrid key in the background, without touching their ciphertext. Details: [Post-quantum cryptography](apps/docs/content/security/post-quantum.md).

> [!NOTE]
> Locksmith is in beta. Releases are betas below 1.0 (pre-releases on GitHub), and you can self-host them today. The hosted service, Locksmith Cloud, is not open yet. The post-quantum implementations are not yet independently audited, which is why every one is paired with a classical algorithm.


## Install

Pick the way you want to run it.

| You want to | Start here |
|---|---|
| Run Locksmith for your team on your own server | [Self-host with Docker Compose](#self-host-with-docker-compose) |
| Use `smith`, the command line, on your machine | [Install the CLI](#install-the-cli) |
| Connect Claude Code, Cursor, Codex or another agent | [Connect an agent](#connect-an-agent) |
| Work on Locksmith itself | [Build from source](#build-from-source) |

Every [release](https://github.com/locksmith-hq/locksmith/releases) has the `smith` binaries, a `compose.yaml` pinned to that release's images, an `env.example`, and a `manifest.json` with the SHA-256 of every file, signed with minisign and cosign. The commands below pick the newest release; set `VERSION` yourself to pin one.

### Self-host with Docker Compose

You need Docker with the Compose plugin and about 2 GB of free memory. The install runs the console and API, the gateway, sign-in and Postgres, from the images `ghcr.io/locksmith-hq/locksmith` and `ghcr.io/locksmith-hq/locksmith-keycloak`.

```sh
mkdir locksmith && cd locksmith
VERSION=$(curl -fsSL https://api.github.com/repos/locksmith-hq/locksmith/releases | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p' | head -1)
curl -fLO "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/compose.yaml"
curl -fLO "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/env.example"
cp env.example .env
sed -i.bak "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(openssl rand -hex 24)/" .env && rm .env.bak
docker compose up -d
docker compose logs locksmith | grep setup
```

The first start takes a minute or two. Open the setup link the last command prints (`http://localhost:8080/#/setup/<token>`) and sign up: you become the owner of the install's workspace, and everyone else joins by invite. No mail server is needed.

The keys are made on first start in the `data` volume. Back it up together with the database, because without it no secret can be opened.

Next: [the full install guide](apps/docs/content/self-hosting/quick-start.md), [settings](apps/docs/content/self-hosting/settings.md), [reverse proxy and TLS](apps/docs/content/self-hosting/reverse-proxy.md) (for a machine other than your own), [backup and restore](apps/docs/content/self-hosting/backup.md), [upgrade](apps/docs/content/self-hosting/upgrade.md) and [troubleshooting](apps/docs/content/self-hosting/troubleshooting.md). A Helm chart is in [`infra/helm/locksmith`](infra/helm/locksmith).

### Install the CLI

`smith` runs commands with their secrets, starts agent sessions, sets up agents in a repository and reads the audit log. It works on macOS and Linux.

```sh
curl -fsSL https://raw.githubusercontent.com/locksmith-hq/locksmith/main/install.sh | sh
smith doctor
```

The [installer](install.sh) installs `smith` with the `locksmithd` daemon and `locksmith-mcp` server it runs beside it: it picks your platform's binaries from the newest release, checks each SHA-256 against the release manifest and, when `minisign` is installed, the manifest's signature. Set `LOCKSMITH_VERSION` to pin a release or `LOCKSMITH_BIN_DIR` to choose where it goes. To download and verify by hand, see [Install the CLI](apps/docs/content/get-started/install-the-cli.md). After that, `smith self update` finds, verifies and installs newer releases by itself.

### Connect an agent

In a repository, `smith init` finds the agents it uses and adds, for each, the hooks that block secret reads and the Locksmith MCP server. `smith doctor` then shows each agent's protection.

```sh
cd my-repo
smith init --dry-run   # print what it would change
smith init             # asks before each change
```

For Claude Code there is also a plugin with the hooks, the MCP server and skills:

```text
/plugin marketplace add locksmith-hq/locksmith
/plugin install locksmith@locksmith
```

To work through a Locksmith gateway with nothing installed locally, use the gateway plugin in [`integrations/claude-gateway`](integrations/claude-gateway), or point any MCP client that supports OAuth at `<gateway>/mcp`. Claude Code, Cursor, Codex, Gemini CLI and GitHub Copilot are protected today; see [Connect an agent](apps/docs/content/get-started/connect-an-agent.md) for the full list and [`integrations/`](integrations) for each agent's known gaps.

### Build from source

<details>
<summary>Toolchain and local stack</summary>

You need Rust (see `rust-toolchain.toml`), Node 22, [just](https://github.com/casey/just) and Docker. macOS and Linux are supported.

```sh
git clone https://github.com/locksmith-hq/locksmith
cd locksmith
npm install   # dependencies and git hooks
just up       # local stack: Postgres, OpenBao, Keycloak, Grafana
npm run dev -w @locksmith/web   # the console, with hot reload
just down     # stop the stack
```

[CONTRIBUTING.md](CONTRIBUTING.md) has the checks to run before a pull request.

</details>

## Features

| | |
|---|---|
| 🔐 **Secrets** | Workspaces, projects and environments, with versioned secrets sealed in your browser or on your machine. Share a saved secret by link. A local vault on your machine for one developer. |
| 🚪 **Agent gateway** | Relays for HTTP APIs, Git, Postgres and AWS (SigV4 and short-lived STS credentials), and an MCP gateway. Bindings map a secret to the hosts it may reach; responses are redacted. |
| 🤖 **Agent connectors** | `smith`, a local MCP server, hooks for Claude Code, Cursor, Codex, Gemini CLI and GitHub Copilot, and a Claude plugin that connects to a gateway with OAuth. Workload identity for CI. |
| 🧑‍💼 **Control** | Web console: agents, grants, sessions and activity. Revoke one session or block every agent of a user. Secret values never render. |
| 👥 **Teams** | Sign-in with email and password, Google or GitHub, with sign-in codes by email. Users, roles, invites, production environments only managers can change, and notifications. |
| 📜 **Audit** | An append-only, hash-chained audit log per workspace, with verification and export. |
| ⚛️ **Post-quantum** | Hybrid ML-KEM and ML-DSA for TLS, sealed values, share links, agent tokens and audit checkpoints. |
| 🏠 **Run it anywhere** | Self-host with one Docker Compose bundle or Helm, or run `smith` on your machine only. |

## How it works

```mermaid
flowchart LR
    A["AI agent<br/>(Claude Code, Cursor, Codex)"] -- "lsk_ token / MCP / smith run" --> GW["Locksmith gateway"]
    CP[("API<br/>ciphertext only")] -- "wrapped keys" --> GW
    K["Key provider<br/>(KMS or local keys)"] -. "unwrap" .-> GW
    GW -- "signs / relays / injects" --> G["Git"]
    GW --> H["HTTP APIs"]
    GW --> DB["Postgres"]
    GW --> AWS["AWS"]
    GW -. "every use" .-> L["Audit log"]
    U["You: console, smith"] -- "sign in, grant, revoke" --> CP
```

1. You store a secret. It is sealed before it leaves your browser or machine.
2. You start a session for an agent, or connect the agent once, with the scopes and hosts it may use.
3. The agent gets an opaque `lsk_` token, a relay address or an MCP tool, never the value.
4. The gateway decrypts the key, makes the call, redacts the response and writes an audit record.
5. You watch, revoke or block from the console, or with `smith server revoke` (`smith revoke` for sessions on your own machine).

## Documentation

The documentation is at **[docs.withlocksmith.com](https://docs.withlocksmith.com)**. Its source is [`apps/docs/content`](apps/docs/content); run it locally with `npm run dev -w @locksmith/docs`.

- Get started: [introduction](apps/docs/content/get-started/introduction.md), [concepts](apps/docs/content/get-started/concepts.md), [cloud and self-hosted](apps/docs/content/get-started/cloud-and-self-hosted.md)
- Secrets: [add and edit](apps/docs/content/secrets/add-and-edit-secrets.md), [projects and environments](apps/docs/content/secrets/projects-and-environments.md), [run with secrets](apps/docs/content/secrets/run-with-secrets.md), [share links](apps/docs/content/secrets/share-links.md)
- Agent gateway: [how it works](apps/docs/content/agent-gateway/how-it-works.md), [HTTP relay](apps/docs/content/agent-gateway/http-relay.md), [Git, databases and AWS](apps/docs/content/agent-gateway/git-databases-and-aws.md), [sessions](apps/docs/content/agent-gateway/sessions.md), [agent policy](apps/docs/content/agent-gateway/agent-policy.md), [audit log](apps/docs/content/agent-gateway/audit-log.md)
- Security: [security model](apps/docs/content/security/security-model.md), [post-quantum](apps/docs/content/security/post-quantum.md)
- Sign-in: [ways to sign in](apps/docs/content/sign-in/providers.md), [account linking](apps/docs/content/sign-in/account-linking.md), [single sign-on](apps/docs/content/sign-in/single-sign-on.md), [two-factor authentication](apps/docs/content/sign-in/two-factor-authentication.md)
- Reference: [smith commands](apps/docs/content/reference/cli.md), [integrations](apps/docs/content/reference/integrations.md), [releases](apps/docs/content/reference/releases.md), [licensing](apps/docs/content/reference/licensing.md)

## Security

- Agents never receive secret values. They get relay access, delegation or short-lived scoped credentials (`lsk_` tokens).
- Every protection is labelled honestly:
  - **Prevention**: the secret never reaches the agent (relays, signing, injection).
  - **Containment**: a leaked token is scoped, short-lived and revocable.
  - **Detection**: redaction and the tamper-evident audit log show what happened.
- Unlock, export and read never depend on a plan, a bill or a licence check. Writing doesn't either on your own server; in Locksmith Cloud, an unpaid renewal stops it until you pay.
- The backend, the CLI and everything that touches a secret are written in Rust; secrets live only in `secrecy`/`zeroize` types and are never printed, logged or serialised.
- Scripted extraction attempts run against the gateway on every pull request, and live-agent attempts nightly.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Releases

Releases are published on [GitHub](https://github.com/locksmith-hq/locksmith/releases) and listed in [CHANGELOG.md](CHANGELOG.md). Maintainers cut one from Actions > Cut release, which sets the version, writes the changelog and tags it; the release workflow then builds, signs and publishes the binaries and images. Images are tagged with the full version, so pin one in production.

## Repository layout

<details>
<summary>What lives where</summary>

| Path | Contents |
|---|---|
| `crates/` | Rust libraries and binaries (`smith`, `locksmithd`, `locksmith-mcp`, crypto, gateway, audit) |
| `services/` | Rust backends: the API (`control-plane`), the gateway, and the `locksmith` server binary |
| `agent-audit/` | Agent Audit: records what agents do on a computer (Linux, macOS, Windows) |
| `apps/` | web console, docs, website, desktop app (Tauri, in development) |
| `packages/` | shared TypeScript: SDK, API types, seal, emails |
| `design-system/` | the UI component kit, `@locksmith-hq/ui` |
| `integrations/` | agent plugins and hooks |
| `infra/` | Docker images, Compose stacks and the Helm chart |
| `tests/` | end-to-end and adversarial tests |
| `scripts/` | tooling |

</details>

## Contributing

Humans and agents are both welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). If Locksmith is useful to you, a ⭐ helps other people find it.

## Licences

- The server (`services/`, `apps/web`) is licensed under AGPL-3.0-only: see [LICENSE](LICENSE).
- The `smith` CLI, libraries, SDKs, connectors, integrations, the desktop app and the docs are licensed under Apache-2.0: see [LICENSE-APACHE](LICENSE-APACHE).
- Agent Audit (`agent-audit/`) is Apache-2.0 too, except its Linux kernel program, which is GPL-2.0: see [LICENSING.md](LICENSING.md).
- Third-party components keep their own licences: see [THIRD_PARTY.md](THIRD_PARTY.md).

[LICENSING.md](LICENSING.md) says which licence covers which part, and how paid features stay out of this repository.
