---
description: Set up Claude Code, Cursor, Codex and other agents so they work through Locksmith and cannot read your secrets.
nav: Connect an agent
---

# Connect an agent

There are two ways to connect an agent. Use `smith init` when the agent runs on your machine next to a local vault,
and the gateway plugin when the agent should work through a Locksmith gateway (self-hosted or Locksmith Cloud) with
nothing installed locally.

## In a repository, with smith

Run `smith init` in the repository. It finds the agents the repository uses and adds, for each, the hooks that block
secret reads and the Locksmith MCP server.

```sh
cd my-repo
smith init           # asks before each change
smith init --dry-run # only print what it would change
smith doctor         # shows each agent's protection
```

`smith init` also writes `.locksmith.toml` (which project and environment this repository uses), adds `.env` to
`.gitignore` and installs a pre-commit scanner. From 0.2.0, it also moves a `.env` file to the workspace you are signed in
to with `smith login --user`, and lists its keys for `smith run --server`. Without a sign-in, the file stays where it is.
0.1.1 imports the file into the local vault.

## Claude Code plugin

The Claude Code plugin bundles the hooks, the MCP server and skills that tell Claude how to work with Locksmith.

```sh
/plugin marketplace add locksmith-hq/locksmith
/plugin install locksmith@locksmith
```

## Through a gateway, with nothing installed

The `locksmith-gateway` plugin connects Claude to a Locksmith gateway's MCP server. On first use Claude opens the
console's Connect page: sign in, choose the workspace and click Allow. The agent gets a short-lived token that never
enters the model's context, and can use the secrets you can use yourself.

For Locksmith Cloud:

```sh
/plugin marketplace add locksmith-hq/locksmith
/plugin install locksmith-gateway@locksmith
```

Then run `/mcp`, choose `locksmith` and pick Authenticate. In the Claude app, add the `locksmith-hq/locksmith`
marketplace under Customize > Plugins and install `locksmith-gateway`.

From 0.2.0, the agent stays signed in for the workspace's sign-in length, counted from when you clicked Allow: 90 days,
unless an owner or admin picks 30, 60, 180 or 365 days under **Agent Gateway > Policies**. A week before it ends, you're
told in the inbox and by email, and you sign the agent in again the same way. Agent identities don't have a sign-in
length.

Any other MCP client that supports OAuth for MCP connects the same way to `<gateway>/mcp`. In the console, open
**Agent Gateway > Agents** and choose **Connect an AI tool**: pick your tool, then click its link or paste its lines, and
allow it in the browser. The page says when it is allowed.

> [!SELF-HOSTED]
> A self-hosted install lists the plugin in its own marketplace, with its gateway address built in, so nobody types a
> URL. See the plugin's README in `integrations/claude-gateway`.

## Agent code and frameworks

From 0.2.0, code that runs without a user, such as a service built on an agent framework or a scheduled job, signs in as
an agent of its own. It uses OAuth client credentials, which the official MCP libraries support, so there is nothing of
Locksmith's to install:

1. An owner or admin chooses **New agent** under **Agent Gateway > Agents** and gives it access to the secrets it needs.
2. The console shows two settings to copy together, `LOCKSMITH_AGENT_ID` and `LOCKSMITH_ENROLLMENT_SECRET` (its access
   key, shown once). Put them where the code runs, from your secret store.
3. Pick your framework on the same page and paste its lines. They read the two settings from the environment, so they
   hold no secret. The same lines are always under **Administration > Connect AI tools > Agent MCP**.

For a framework that is not listed, any OAuth client works:

| Setting | Value |
|---|---|
| MCP server | `<gateway>/mcp` (Streamable HTTP) |
| Grant type | `client_credentials` |
| Client ID | the agent ID (`agt_...`) |
| Client secret | the access key (`lse_...`), in HTTP Basic or in the body |
| Issuer | the `issuer` in `<console>/v1/oauth/.well-known/oauth-authorization-server` |

The access token lasts 15 minutes. The library asks for a new one by itself. Removing or blocking the agent, or
resetting its access key, ends its access in 15 minutes at most. Always set the issuer in your code: the library then
sends the access key nowhere else.

A workload that already has an identity token of its own, such as a CI job or a Kubernetes pod, needs no access key: see
[Workload identity](../agent-gateway/workload-identity.md).

## Supported agents

`smith doctor` prints each agent's protection: **prevention** means a hook blocks secret reads and environment dumps
before they run; **none** means only the MCP server is set up and nothing blocks the agent's own shell.

| Agent | Set up with | Protection |
|---|---|---|
| Claude Code | the plugin, or `smith init` | prevention |
| Cursor | `smith init` | prevention (the `Grep` hook is not yet confirmed live) |
| Codex | `smith init`, then trust the project and review its hooks once with `/hooks` | prevention, once the hooks are reviewed |
| Gemini CLI | `smith init`, then trust the folder in `gemini` | prevention, in a trusted folder |
| Antigravity (app, IDE, `agy`) | `smith init` | prevention on your own computer, confirmed with `agy`; its cloud, Remote Agents, is not protected |
| GitHub Copilot (VS Code agent mode, CLI) | `smith init` | prevention (the hook blocks on its own before Copilot's fail-open timeout; not yet confirmed live) |
| Cline | `smith init`, and add the MCP server in Cline's MCP Servers panel | prevention, confirmed with the Cline CLI (a block ends the whole run; the VS Code extension is unconfirmed) |
| OpenCode | `smith init` | prevention |
| Kiro | `smith init` | not protected yet (hook installed, not yet confirmed against a live agent) |
| Windsurf (Devin Desktop) | `smith init` | not protected yet (hook installed, not yet confirmed against a live agent) |
| Any other MCP client | add the MCP entry by hand | none |

Each agent's folder under [`integrations/`](https://github.com/locksmith-hq/locksmith/tree/main/integrations) says
what is blocked and the known gaps.

## Next

- Limit what an agent can do through a gateway, and approve what it asks for:
  [Limits and approvals](../agent-gateway/limits-and-approvals.md).
- Decide what an agent on your machine may do without your passphrase: [Agent policy](../agent-gateway/agent-policy.md).
- Start a bounded session for an agent: [Sessions](../agent-gateway/sessions.md).
