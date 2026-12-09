<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/app-icon-dark.svg">
  <img src="docs/brand/app-icon-light.svg" alt="Locksmith logo" width="120" height="120">
</picture>

# Locksmith

**Give AI agents the power to act, never the key.**

An open-source secrets platform and credential gateway for AI coding agents. Your agents push to Git, call APIs, query databases and use AWS without ever holding a credential.

[![ci](https://github.com/locksmith-hq/locksmith/actions/workflows/ci.yml/badge.svg)](https://github.com/locksmith-hq/locksmith/actions/workflows/ci.yml)
[![adversarial](https://github.com/locksmith-hq/locksmith/actions/workflows/adversarial.yml/badge.svg)](https://github.com/locksmith-hq/locksmith/actions/workflows/adversarial.yml)
[![License: AGPL-3.0 / Apache-2.0](https://img.shields.io/badge/license-AGPL--3.0%20%2F%20Apache--2.0-blue)](#licences)
[![Rust](https://img.shields.io/badge/built%20with-Rust-orange?logo=rust)](rust-toolchain.toml)
![Status: pre-release](https://img.shields.io/badge/status-pre--release-yellow)

[Why](#why-locksmith) · [Features](#features) · [How it works](#how-it-works) · [Quick start](#quick-start) · [Roadmap](#roadmap) · [Security](#security-promise) · [Contributing](#contributing)

</div>

---

## Why Locksmith

AI agents now write, ship and operate software, and every action needs a credential. Today that is a token pasted into `.env`, where it leaks into the agent's context, shell history, transcripts and logs, and stays valid until someone notices. Secrets managers were built for humans and servers, not for a process that reads everything it can reach and can be talked into printing it.

Locksmith is built around that new user:

- **Delegation, not handover.** The agent asks Locksmith to act. Locksmith signs, relays or injects the credential for a session a human started. The key never enters the agent's process.
- **Zero-knowledge by design.** The control plane stores only ciphertext. Values are sealed in your browser or on your machine and decrypted only inside a gateway.
- **Every use is accountable.** Sessions are scoped, short-lived and revocable in seconds. Every use lands in a tamper-evident, hash-chained audit ledger.

## Features

| | |
|---|---|
| 🔐 **Secrets vault** | Orgs, projects and environments; versioned secrets under envelope encryption. A local vault on your machine, a Hub for teams. |
| 🚪 **Agent gateway** | Relays for HTTP APIs, Git, Postgres and AWS (SigV4 and short-lived STS credentials). Host allowlists and response redaction. |
| 🤖 **Agent connectors** | `smith` CLI, a local MCP server and hooks for Claude Code, Cursor and Codex. More agents and a remote MCP are on the way. |
| 🧑‍💼 **Human control** | Web console and desktop app (macOS and Linux): see what every agent did, approve access, revoke one session or pause every agent. Secret values never render. |
| 📜 **Audit and detection** | Append-only, hash-chained audit ledger per org, with verification and export. Honey-token secrets alert on any use. |
| 👥 **Team product** | Sign-in with email, Google or GitHub, roles, Cedar policies, time-boxed access requests, Slack and email notifications. |
| 🏠 **Run it anywhere** | Our cloud, or self-host. Open source under AGPL-3.0 and Apache-2.0. |

## How it works

```mermaid
flowchart LR
    A["AI agent<br/>(Claude Code, Cursor, Codex)"] -- "lsk_ token / MCP / smith run" --> GW["Locksmith gateway<br/>(locksmithd locally)"]
    CP[("Control plane<br/>ciphertext only")] -- "wrapped keys" --> GW
    KMS["KMS<br/>(OpenBao locally)"] -. "unwrap" .-> GW
    GW -- "signs / relays / injects" --> G["Git"]
    GW --> H["HTTP APIs"]
    GW --> DB["Postgres"]
    GW --> AWS["AWS"]
    GW -. "every use" .-> L["Audit ledger"]
    U["You: console, desktop app, smith"] -- "sign in, approve, revoke" --> CP
```

1. You store a secret. It is encrypted before it leaves your browser or machine.
2. You start a session for an agent (or approve its request) with a scope, a TTL and the hosts it may reach.
3. The agent gets an opaque `lsk_` token, a relay or an MCP tool, never the value.
4. The gateway unwraps the key, performs the call, redacts the response and writes an audit record.
5. You watch, revoke or pause from the console, the desktop app or `smith revoke`.

## Quick start

### Run it with Docker

Each [release](https://github.com/locksmith-hq/locksmith/releases) ships a `compose.yaml` and an `env.example` for the images `ghcr.io/locksmith-hq/locksmith` and `ghcr.io/locksmith-hq/locksmith-keycloak`.

```sh
VERSION=x.y.z   # the release you want
curl -fLO "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/compose.yaml"
curl -fLO "https://github.com/locksmith-hq/locksmith/releases/download/v$VERSION/env.example"
cp env.example .env               # then set POSTGRES_PASSWORD in .env
docker compose up -d
docker compose logs locksmith | grep setup
```

Open the setup link the last command prints (`http://localhost:8080/#/setup/<token>`) and sign up: you become the owner, and everyone else joins by invite. The keys are made on first start in the `data` volume; back it up with the database, because without it no secret can be opened.

Next: [quick start](apps/docs/content/self-hosting/quick-start.md), [settings](apps/docs/content/self-hosting/settings.md), [reverse proxy and TLS](apps/docs/content/self-hosting/reverse-proxy.md), [backup and restore](apps/docs/content/self-hosting/backup.md), [upgrade](apps/docs/content/self-hosting/upgrade.md) and [troubleshooting](apps/docs/content/self-hosting/troubleshooting.md).

### Build from source

You need Rust (see `rust-toolchain.toml`), Node 22, [just](https://github.com/casey/just) and Docker. macOS and Linux are supported today.

```sh
git clone https://github.com/locksmith-hq/locksmith
cd locksmith
just up     # start the local stack
just ci     # fmt, lint, tests, layout and task checks
just down   # stop the stack
```

### Use it with your agent

| Agent | Integration |
|---|---|
| Claude Code | Plugin with hooks, MCP server and skills: `/plugin marketplace add locksmith-hq/locksmith`, then `/plugin install locksmith@locksmith` |
| Cursor | Hooks and MCP config in [`integrations/cursor`](integrations/cursor) |
| Codex | Config in [`integrations/codex`](integrations/codex) |

What an agent may do without your passphrase is set in a human-owned `agent-policy.toml`: see [integrations/README.md](integrations/README.md).

## How it is built

- **Harness first.** A local stack (`just up`) with Postgres, OpenBao, Keycloak and Grafana, exposed to agents through MCP, plus `just leak-scan`, which hunts every encoding of a canary secret through the DB, logs, traces and transcripts.
- **Adversarial by default.** Scripted and live-agent extraction attempts run on every PR and nightly.

## Roadmap

| Phase | Status |
|---|---|
| **0. Harness**: local stack, leak scanning, data and cloud foundations | ✅ Done |
| **1. First slice**: control plane, envelope crypto, HTTP gateway, agent connector, audit ledger, adversarial gate, desktop and web builds | ✅ Done |
| **2. Team product**: sign-in, cloud dev environment, web console, browser-sealed secrets, sessions and revoke, orgs, Cedar policies, access requests, notifications, remote MCP, honey tokens | 🚧 In progress |
| **3. Delegation beyond HTTP**: Git ✅, AWS STS, Postgres relay, workload identity for CI and Kubernetes | 🚧 In progress |
| **4. Deployable**: more agent plugins, one-command self-host, signed releases, SDKs | Planned |
| **5–6. Parity and GA**: rotation and dynamic secrets, syncs, Terraform and Kubernetes, SAML and SCIM, external pentest, Windows | Planned |

## Security promise

- Agents never receive secret values. They get relay access, delegation or short-lived scoped credentials (`lsk_` tokens).
- Every protection is labelled honestly:
  - 🛡️ **Prevention**: the secret never reaches the agent (relays, signing, injection).
  - 📦 **Containment**: a leaked token is scoped, short-lived and revocable.
  - 🔎 **Detection**: redaction, honey tokens and the tamper-evident audit ledger show what happened.
- Unlock and export are never blocked because of licensing, billing or update failures.
- Everything that touches a secret is written in Rust; secrets live only in `secrecy`/`zeroize` types and are never printed, logged or serialised.

> [!WARNING]
> Locksmith is pre-release software. Do not rely on it to protect production credentials yet. To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Repository layout

| Path | Contents |
|---|---|
| `crates/` | Rust libraries and binaries (`locksmithd`, `smith`, `locksmith-mcp`, crypto, gateway, audit) |
| `ee/` | source-available enterprise layer (Rust), see [LICENSING.md](LICENSING.md) |
| `services/` | axum backends (control plane, gateway) |
| `apps/` | web console, docs, site, desktop (Tauri) |
| `packages/` | shared TypeScript and the design system |
| `integrations/` | thin agent plugins |
| `infra/` | Docker Compose stack (Helm and OpenTofu to come) |
| `tests/` | end-to-end and adversarial tests |
| `scripts/` | tooling |

Product notes: [PRODUCT.md](PRODUCT.md).

## Contributing

Humans and agents are both welcome. If Locksmith is useful to you, a ⭐ helps other people find it. See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).

## Licences

- Server components (`services/`, `apps/web`) are licensed under AGPL-3.0-only: see [LICENSE](LICENSE).
- SDKs, CLI, crates, plugins, schemas, desktop and docs are licensed under Apache-2.0: see [LICENSE-APACHE](LICENSE-APACHE).
- Vendored third-party data is listed in [THIRD_PARTY.md](THIRD_PARTY.md).
