---
description: How agents use secrets through Locksmith by relay, delegation or short-lived credentials, without holding them.
nav: How the gateway works
---

# How the gateway works

The gateway is the only part of Locksmith that decrypts a secret, and it does so only to act for an agent. An agent
never receives a value. It asks the gateway to act in one of three ways.

| Way | What the agent holds | What the gateway does | Used for |
|---|---|---|---|
| Relay | An opaque `lsk_` token, or an MCP tool | Makes the call, attaches the key, redacts the response | HTTP APIs, MCP servers, Git, PostgreSQL, Google Cloud, AWS |
| Delegation | A signed request it cannot reuse | Signs the request with the key (for example AWS SigV4) | AWS, [SSH logins](ssh.md) |
| Short-lived credentials | A credential that expires in minutes | Issues it from the long-lived key (for example AWS STS) | Tools that need their own credential |

## What is checked on every call

1. **Who is calling.** The agent's token is short-lived and signed; a revoked session or a blocked user stops it at
   once.
2. **What it may use.** The secret must be granted to the agent, directly or through its user.
3. **Where it may go.** The call must go to the host the secret is bound to. A key for `api.stripe.com` is never sent
   anywhere else, and private addresses are refused unless you allow them.
4. **What comes back.** The response is scanned for the key and its common encodings, which are redacted.
5. **What needs a yes.** A call that the agent's [limits](limits-and-approvals.md) hold waits until a user approves it.
6. **What happened.** Every call is written to the [audit log](audit-log.md).

## Where the gateway runs

| | Gateway |
|---|---|
| On your machine | `locksmithd`, the local daemon, holds the unlocked vault and relays for `smith`. |
| Self-hosted | The `gateway` service of the compose bundle, on port 8081. |
| Locksmith Cloud | A gateway that serves every workspace; each request names its workspace in the agent's token. |

## Agents over MCP

The gateway is also an MCP server at `<gateway>/mcp`. An MCP client signs in through the console with OAuth, then
lists the keys it may use and asks the gateway to make requests with them. The gateway can also front a company's
own MCP servers and hold their credentials, so the agent's MCP file holds none: see [MCP servers](mcp-servers.md) for
connecting one and deciding who may call its tools, and `smith mcp bridge` in the [CLI reference](../reference/cli.md).

From 0.2.0, it also serves Locksmith's own skills, for clients that read MCP skills:

| Skill | What it teaches the agent |
|---|---|
| `locksmith-relay` | Use a secret through the relay: list the keys it may use, send the request, and what each refusal means. |
| `locksmith-access` | Ask for access to a secret or a tool ([access requests](../secrets/access-requests.md)), without asking anyone to paste a secret. |
| `locksmith-held-calls` | Handle a call held for a user's approval or refused by an access rule. |

They are the same on every install and hold no workspace data. A company's own skills come from its servers, through
[Smith MCP](mcp-servers.md#skills-from-a-server).
