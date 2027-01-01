---
description: Let an AI app manage projects, environments and secrets in Locksmith through the hub MCP, with only the access you authorize.
nav: Authorize an app
since: 0.2.0
---

# Authorize an app

The hub MCP lets an AI app (Claude, Cursor, or any other MCP client) do the setup work you would otherwise do in the
console: create projects, add environments, create secrets and check who can use them. The app works as you, but only
where and as far as you authorize it. It never sees the value of a secret.

## Connect the app

Add the hub MCP's address to your app as a remote MCP server. You find the address in the console under **Administration
> Connect AI tools > Hub MCP**. When the app connects, Locksmith opens the **Authorize** page in your browser.

## Choose what it may do

The Authorize page has two parts:

- **Where it may work.** Pick the projects and environments the app may work in. Production environments are marked
  with a lock. Projects you add later are not included until you authorize them too. A project or environment the app
  creates itself is added to its access.
- **This will allow access to.** Pick a level for each area: **No access**, **View**, **View and change**, and for
  secrets also **Change only** (create secrets without seeing the list). A preset (**View everything**, **Developer** or
  **Everything you can do**) fills in all areas at once.

You only see the areas and levels your role can give. A member, for example, can let an app view agent access but not
change it.

| Area | View | Change |
| --- | --- | --- |
| Projects and environments | List projects and environments | Create projects and environments, rename them, mark one as production |
| Secrets | List secrets and their versions | Create a secret (its value is set in the console) |
| Agent access | List agents and their grants | Take a grant away |
| Agent setup | List bindings and MCP servers | Add an agent, give it a secret for up to a year, bind a secret to a site, connect an MCP server |
| Users | List users and their roles | Invite a member by email |
| Audit log | Read recent activity | |

An app never sees a secret's value, an agent's access key or an invite link. It also never gives, binds or connects a
secret that is restricted or in a production environment, and it can mark an environment as production but never unmark
it: a user does those in the console.

Press **Authorize**. The app gets access until you remove it, for 60 days at most; after that it asks you again.

## When the app needs more

If the app tries something you did not authorize, such as a secret in another project, Locksmith refuses and the app
asks you again. The Authorize page opens with what the app already has and marks the new request. Authorizing again
replaces the app's access with what you choose then.

## Change or remove it

In the console, **Connect AI tools › Clients** lists the apps you authorized. Remove one there and its access ends at
once. An owner or admin can narrow or remove anyone's app, but cannot give it more: only the user who authorized it
can.

Every call the app makes is in the audit log, under your name, as `mcp.call`. Authorizing, changing and removing an
app are recorded as `mcp.connection_authorized`, `mcp.connection_changed` and `mcp.connection_removed`.

An app keeps a refresh token, and each use replaces it. If a replaced token is used again more than a minute later, a copy
may be in someone else's hands: Locksmith signs that app out where the token came from, records
`mcp.connection_token_reused`, and the app asks you to authorize it again.

## Workspace limits (Team)

On the Team, Business and Enterprise plans, an owner or admin can set the most any app may be authorized to do in the workspace,
per area, with a separate limit for production environments: choose **Edit limits** under **Connect AI tools › Limits**.
The tab has projects and environments, secrets, agent access and the audit log. `PUT /v1/mcp/limits` in the [HTTP
API](../reference/http-api.md) also takes `agent_setup` and `users`. The Authorize page then offers nothing above the
limit, and every call an app makes is held to it, including what was authorized before the limit was set. In a
production environment the lower of the two limits applies.

## Changes that wait for approval (Enterprise)

On the Enterprise plan, an owner or admin can have changes by apps wait until a user approves them: every change in a
production environment, changes to projects and environments, to secrets or to agent access, or both. Turn this on in the
**Edit limits** dialog under **Connect AI tools › Limits**. Viewing never waits.

When an app makes such a change, Locksmith doesn't run it. The app is told that the change waits for approval, with an
id like `hap_…`, and the change shows under **Connect AI tools › Approvals**. The user who authorized the app, or an
owner or admin, approves or declines it there. After an approval, the app makes the same call again (the same tool with
the same arguments) within an hour, and it runs once. If that call fails, the approval is kept,
so the app can try again within the hour. After a refusal, the same call is refused for an hour. A change
that nobody decides closes after a day.

The approvals list shows the tool, the area, whether it is in production, and the call's arguments with anything that
looks like a credential masked. It never shows a secret's value.

Turning approvals on needs Enterprise. Deciding a change, and turning approvals off, work on any plan, so a workspace
that leaves Enterprise can still let its waiting changes through or stop holding them.
