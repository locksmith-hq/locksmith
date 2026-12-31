---
description: Ask for a secret, an environment or an MCP server you need for a while. Someone who can give it answers, and it ends by itself.
nav: Access requests
since: 0.2.0
---

# Access requests

When you need a secret you cannot use, ask for it in the console instead of having the value sent to you. Someone who
may give the access answers, and it ends by itself. You see the secrets of the projects you are in, and you ask for
those. You ask for an [MCP server](../agent-gateway/mcp-servers.md) in the same way.

## Ask

1. Open **Approvals** and choose **Ask for access**, or pick **Ask for access** in the menu of a secret's row.
2. Pick the project and the environment, then up to 10 secrets, or the whole environment.
3. Choose what you need: to use them, or also to save new versions. Then for how long, and why.

For an MCP server, pick **An MCP server**, the server, and which of its tools: queries only, queries and mutations, or
everything, which includes tools that delete. You ask for a server and never for one tool. A server's own page has
**Ask for access** too.

Production and tools that delete are given for a day at most, anything else for 30 days. A request that nobody answers
closes after a week, and you can take yours back until then.

## Answer

The project's admins and the workspace's owners and admins get every request in their inbox and by email. For an MCP
server its stewards get it in place of a project's admins. They approve it under **Approvals**, for the time asked for
or less, or deny it. The same request can be made again an hour after a no.

- Nobody approves their own request, owners included.
- If you use two-factor authentication, approving production, or tools that delete, asks you for a code.
- A request for an MCP server shows how many of its tools a yes opens and how many stay closed. A yes never opens a tool
  that an access rule denies or that nobody has reviewed, and a tool that needs approval for each call still does.

### Your manager first

On the Team plan a workspace can know who each user's manager is, from the company's directory or set on the user's page
under **User Management**. Your request then goes to your manager first, when they may give it:

- They may give what they can use themselves, by their role or access with no end. Access that ends, such as
  what they got from a request, does not count, and neither do tools whose calls wait for approval when they use them.
- They may not give production, a restricted secret, or tools that delete. Those go to the admins at once, as everything
  does when you have no manager.
- When your manager has not answered in four hours, or leaves the workspace, the admins are asked too. They can answer
  at any time before that.

Your agent's request goes to your manager once you send it on. The agent never hears who was asked.

## When an agent asks

An agent that meets a secret it may not use asks for it with the `request_access` tool, with its reason and a length.
You hear it first, in your inbox and by email, because it is your agent:

- If you have the access yourself, you approve it under **Approvals**.
- If you do not, you send the request on, and the admins answer it. Until you send it, nobody else is asked.

The access is that agent's alone. You and your other agents get nothing from it, and the agent can only use the secret,
never change it. An agent that works for no user asks the admins directly.

An agent asks for an MCP server by its name. It gets the same answer whether or not your workspace has one like that,
and you see which it is. Once it is approved, the agent is told where to find the server.

The agent is told to go on with other work, and checks with `check_approval` until someone decides. A yes, a no or no
answer in a day is all it hears: never who decided.

## When it ends

The access ends at its time, with no one having to remember it. Whoever asked, whoever approved, and the admins can end
it sooner under **Approvals**, and it stops within 10 seconds. An SSH session that is already open stays open.

To keep the access longer, choose **Ask for more time**. It is a new request, and someone answers it too.

The audit log records who asked, who answered and as what, and when the access ended. It does not hold the reason you
wrote, which stays with the request.
