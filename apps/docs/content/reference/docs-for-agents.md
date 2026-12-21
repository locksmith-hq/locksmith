---
description: Let your AI agent read these docs: the docs MCP server, Markdown copies of every page and llms.txt.
nav: Docs for agents
---

# Docs for agents

Your coding agent can read these docs itself, so it answers questions about Locksmith from the current version
instead of from memory. Connect the docs MCP server, or point the agent at the Markdown copies.

## Connect the docs MCP server

The server is at `https://docs.withlocksmith.com/mcp`. It is public and read-only: no sign-in, no key, and it reaches
nothing but these docs. It speaks Streamable HTTP.

```bash tab="Claude Code"
claude mcp add --transport http locksmith-docs https://docs.withlocksmith.com/mcp
```

```json tab="Cursor" title="~/.cursor/mcp.json"
{
  "mcpServers": {
    "locksmith-docs": { "url": "https://docs.withlocksmith.com/mcp" }
  }
}
```

```json tab="VS Code" title=".vscode/mcp.json"
{
  "servers": {
    "locksmith-docs": { "type": "http", "url": "https://docs.withlocksmith.com/mcp" }
  }
}
```

Other agents: add a remote MCP server with the address above.

## What it offers

| Tool | What it does |
|---|---|
| `docs_outline` | Lists the sections and pages, each with its description, the plans it is on and where it runs. |
| `search_docs` | Finds the sections and code examples that match a question. Filters: `plan`, `runs`, `section`. |
| `fetch_doc` | Reads a page, or one section of it by its `#anchor`, as Markdown. |

Every page is also a resource: its Markdown copy. The server's instructions ask the agent to search first, read the
section it needs, cite its address, and check the plans before saying a feature is available.

Each client may make 60 calls a minute. Above that the server answers `429` with `Retry-After`; wait a minute.

## Read the docs as Markdown

- **One page:** add `.md` to its address, as in `https://docs.withlocksmith.com/agent-gateway/sessions.md`, or choose
  **View as Markdown** on the page. The copy starts with front matter: `plans`, `runs`, `status` and the docs version.
- **The index:** [`llms.txt`](https://docs.withlocksmith.com/llms.txt) lists every page with a one-line description,
  and the rules agents follow when they work with Locksmith.
- **Everything:** [`llms-full.txt`](https://docs.withlocksmith.com/llms-full.txt) holds every page in one file.

> [!NOTE]
> The docs MCP server answers questions about Locksmith. To let an agent use your secrets, connect it to your own
> Locksmith instead: [Connect an agent](../get-started/connect-an-agent.md).
