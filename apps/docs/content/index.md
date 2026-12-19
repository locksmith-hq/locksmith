---
title: Locksmith documentation
description: Keep credentials away from AI coding agents. Store secrets per project and environment, and let agents use them through a gateway without ever holding them.
layout: home
---

# Locksmith documentation

Locksmith is a secrets manager and a credential gateway for AI coding agents. You keep secrets per project and
environment, sealed before they leave your browser or machine, and agents call APIs, Git, databases and AWS through
Locksmith without ever holding the credential.

## Where to start

- **New to Locksmith:** read the [Introduction](get-started/introduction.md), then the [Concepts](get-started/concepts.md).
- **Run it yourself:** start Locksmith on your own server with [Docker Compose](self-hosting/quick-start.md).
- **Connect an agent:** set up Claude Code, Cursor, Codex and other agents to work without keys:
  [Connect an agent](get-started/connect-an-agent.md).

## Browse the docs

| Section | What it covers |
|---|---|
| [Get started](get-started/introduction.md) | What Locksmith is, the words it uses, and your first agent working without a key. |
| [Secrets](secrets/projects-and-environments.md) | Projects, environments, adding secrets, running commands with them and share links. |
| [Agent gateway](agent-gateway/how-it-works.md) | Sessions, the HTTP and MCP relays, Git, databases and AWS, agent policy and the audit log. |
| [Self-hosting](self-hosting/index.md) | Install, configure, observe, back up and upgrade your own install. |
| [Sign-in](sign-in/providers.md) | Ways to sign in, account linking, single sign-on (SSO) and two-factor authentication (2FA). |
| [Reference](reference/cli.md) | The `smith` command line, the HTTP API, agent integrations, releases and licences. |
| [Security](security/security-model.md) | How secrets stay sealed, post-quantum keys and how to report a vulnerability. |
