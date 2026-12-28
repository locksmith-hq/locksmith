# Locksmith gateway plugin for Claude

Connects Claude Code (and any Claude surface that installs Claude plugins) to a Locksmith gateway. Claude signs in through the Locksmith console once, then makes authenticated calls and reaches the company's internal MCP servers without ever holding a credential. Nothing is installed locally.

| Part | What it does |
|---|---|
| `.mcp.json` | The gateway's `/mcp` server. It is an OAuth-protected MCP server: on first use Claude opens the console's Connect page, the person signs in and clicks Allow, and Claude receives a 15-minute agent token plus a refresh token. Neither ever enters the model's context. |
| `skills/locksmith-gateway` | How to use `list_my_keys`, `relay_http_request` and `query_database`, and the rules: never read, ask for or print a secret. |
| `skills/locksmith-gateway-blocked` | What to do when the gateway refuses: stop, `explain_block`, tell the person. |
| `icon.png` | The Locksmith app icon (rendered from `docs/brand/app-icon-light.svg`), named by `icon` in `plugin.json`. |
| `hooks/hooks.json` | `SessionStart` adds the rules to every session. `PreToolUse` runs `smith hook` when the `smith` CLI is installed, which blocks reads of secret files and environment dumps. Without `smith` the protection is guidance only, not prevention. Before each call to the gateway, an `mcp_tool` hook tells the gateway which conversation the call belongs to, so the Sessions page shows one session per conversation. An older Claude Code without `mcp_tool` hooks skips it, and each token is then a session of its own. |

## Install (Claude Code and the Claude app)

Nobody types a gateway address. Each channel is a complete copy of this plugin with its gateway address built into `.mcp.json`, listed in its own marketplace: the release-channel pattern from the Claude Code docs. The Claude app installs only plugins that are self-contained inside the marketplace repository (their own `.claude-plugin/plugin.json`, no source in another repo), so a channel copies `skills/` and `hooks/` rather than pointing here.

| Channel | Marketplace | Install |
|---|---|---|
| Locksmith Cloud (production) | this repo: `.mcp.json` names `https://gateway.withlocksmith.com/mcp`, and `.claude-plugin/marketplace.json` lists the plugin | `/plugin marketplace add locksmith-hq/locksmith`, then `/plugin install locksmith-gateway@locksmith` |
| A test environment | its own marketplace, usually in a private repo, so only the team sees it | `/plugin marketplace add <owner>/<repo>`, then `/plugin install <name>@<marketplace>` |
| Self-hosted | your own marketplace | as above |

A channel's `.mcp.json`:

```json
{ "mcpServers": { "locksmith": { "type": "http", "url": "https://gateway.example.com/mcp" } } }
```

In the Claude app: Customize > Plugins > Add > Add marketplace, enter the repository, then install the plugin. A private repository needs your GitHub account connected and the Claude GitHub App given access to it. The console's Connect page shows the install lines when the deployment sets them, and otherwise a `claude mcp add` command with its own address.

After installing, run `/mcp`, choose `locksmith`, and pick Authenticate. The console opens in your browser: sign in, choose the workspace, click Allow.

What the agent gets: a new agent named after the app (for example "Claude Code"), granted the secrets the signing-in person can use themselves (projects where their role is developer or admin). Remove access by deleting the agent, or stop it at once from Agent sessions.

## Other MCP clients and the Claude app

The sign-in is plain OAuth 2.1 for MCP (dynamic client registration and PKCE), so any client that supports it connects the same way to `<gateway>/mcp`. In the Claude app, add a custom connector with that URL.

## How the sign-in works

- The gateway answers an unauthenticated `/mcp` request with `401` and `WWW-Authenticate: Bearer resource_metadata=...` (RFC 9728). The metadata names the authorization server, `<console>/v1/oauth`.
- The client registers itself (RFC 7591), then opens `<console>/connect` with a PKCE challenge. After Allow, the API creates the agent and its grants and returns a one-time code (good for 60 seconds) to the client's redirect URI.
- `POST <console>/v1/oauth/token` exchanges the code and verifier for an agent token. The refresh token is the agent's enrollment secret, replaced at that moment, so only this client holds it.

Settings: the gateway needs `LOCKSMITH_GATEWAY_PUBLIC_URL`. With only that, the gateway is the sign-in's front door: it forwards `<gateway>/v1/oauth` (metadata, register, token) to the control plane, for a control plane MCP clients cannot reach (Locksmith Cloud). The API then needs `LOCKSMITH_OAUTH_ISSUER=<gateway>/v1/oauth`. Where MCP clients can reach the API, set `LOCKSMITH_GATEWAY_AUTHORIZATION_SERVER=<console>/v1/oauth` instead. The API always needs `LOCKSMITH_CONSOLE_URL`, the Connect page's origin.
