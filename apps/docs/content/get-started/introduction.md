---
description: What Locksmith does, the parts it is made of, and the ways to run it.
nav: Introduction
---

# Introduction

AI coding agents need credentials to be useful, and every credential handed to an agent can leak through its
context, its logs or its transcripts. Locksmith removes that risk: the agent asks Locksmith to act, and Locksmith
signs, relays or injects the credential for it. The key never enters the agent's process.

Locksmith is also a secrets manager for one developer, a team or an organization: projects and environments,
versioned secrets, users and roles, and an audit log.

> [!NOTE]
> Locksmith is in beta. The open-source core is in the [repository](https://github.com/locksmith-hq/locksmith)
> and the first beta releases are published. The hosted service, Locksmith Cloud, is not open yet:
> [join the waiting list](locksmith-cloud.md) to hear when it opens.

## What it does

- **Secrets.** Keep secrets per project and environment, with versions. Values are sealed in your browser or on your
  machine before they are sent, so the server stores only ciphertext. See [Add and edit
  secrets](../secrets/add-and-edit-secrets.md).
- **Agent gateway.** Agents call HTTP APIs, MCP servers, Git, Postgres and AWS through Locksmith, and from 0.2.0 Google
  Cloud and SSH servers too, by relay, delegation or short-lived scoped credentials. Every use is checked against what
  the agent was granted. See [How the gateway works](../agent-gateway/how-it-works.md).
- **Control.** See what every agent did, answer its requests, revoke one session or block every agent of a user, from
  the console or the `smith` CLI. See [Sessions](../agent-gateway/sessions.md) and [Limits and
  approvals](../agent-gateway/limits-and-approvals.md).
- **Audit.** Every use lands in a tamper-evident, hash-chained audit log that you can verify. See
  [Audit log](../agent-gateway/audit-log.md).

## How it works

1. You store a secret. It is encrypted before it leaves your browser or machine.
2. You start a session for an agent, or connect the agent once, with the scopes and hosts it may use.
3. The agent gets an opaque `lsk_` token, a relay address or an MCP tool, never the value.
4. The gateway decrypts the key, makes the call, redacts the response and writes an audit record.
5. You watch, revoke or pause from the console or `smith revoke`.

## The parts

| Part | What it is |
|---|---|
| Console | The web app where users manage workspaces, projects, secrets, agents and access. |
| Gateway | The only part that decrypts. It makes calls on an agent's behalf and serves MCP. |
| `smith` | The command line: run commands with secrets, start agent sessions, set up agents, read the audit log. |
| `locksmithd` | The local daemon that holds the unlocked vault on your machine for `smith`. |
| Desktop app | For macOS and Linux: the agents on your computer, their sessions and their approvals. In development, not in a release yet. |
| Agent plugins | Hooks, skills and MCP configuration for Claude Code, Cursor, Codex and other agents. |

## Ways to run it

| | How | Read |
|---|---|---|
| On your own server | One Docker Compose bundle, or a Helm chart: console, API, gateway and sign-in. | [Self-hosting](../self-hosting/index.md) |
| On your machine only | `smith` and `locksmithd` with a local vault, no server. | [Install the CLI](install-the-cli.md) |
| Locksmith Cloud | The hosted service. Not open yet. | [Cloud and self-hosted](cloud-and-self-hosted.md) |
