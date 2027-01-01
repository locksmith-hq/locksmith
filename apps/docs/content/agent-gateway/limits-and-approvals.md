---
description: Limit what an agent can do through the gateway, for one agent or a whole environment, and approve the calls that wait for you.
nav: Limits and approvals
since: 0.2.0
---

# Limits and approvals

Access says which secrets an agent may use. Limits say what it may do with them, and which calls wait until a user
approves them. Limits apply to what goes through the gateway, on every plan. The strictest limit on an agent wins, and a
change works within 10 seconds.

## Limit one agent

Open the agent under **Agent Gateway > Agents**, choose **Limit what this agent can do**, and pick what goes through
without asking:

| Choice | What goes through | What waits for approval |
|---|---|---|
| Everything | Everything its access reaches | Nothing |
| Read only, ask before changes | `GET`, `HEAD` and `OPTIONS` calls, `git clone` and `git fetch` | Other calls, every push, databases, SSH logins and cloud credentials |
| Ask before deletes | Other calls and pushes | `DELETE` calls, pushes that delete or force, databases, SSH logins and cloud credentials |
| Ask every time | `git clone` and `git fetch` | Every call, every push, databases, SSH logins and cloud credentials |
| Custom rules | What your rules allow | What your rules ask for |

The choices go by HTTP method. Some services change things on `GET`, and many read with `POST`, so use custom rules for
those.

You can limit your own agents. Limits that an owner or admin set are changed only by an owner or admin.

### Custom rules

Under **HTTP calls**, each rule names methods, hosts and paths, and says **Allow**, **Ask for approval first** or
**Deny**. An allowed call can have a rate, such as at most 60 calls a minute. The first rule that matches decides, and a
call that matches none is refused. With no rule, every HTTP call goes through.

Under **Other access**, what is not an HTTP call has a choice of its own:

| Access | Choices |
|---|---|
| Git | Allow, ask before deletes and force pushes, ask before every push, or deny (cloning included) |
| Databases and [SSH servers](./ssh.md) | Allow, ask before it connects, or deny |
| Cloud credentials | Allow, ask before they are issued, or deny |
| MCP servers | Follow each server's [access rules](./mcp-servers.md#write-access-rules), or deny |

No limit holds a call to an MCP server's tool: the server's own rules decide that.

## Limit every agent in an environment

In the project's **Settings**, open an environment's menu and choose **Limit agents**. The same choices then apply to
every agent that uses that environment's secrets, now and later.

- The production environments of a new project start with **Read only, ask before changes** for users' agents. Projects
  made before 0.2.0 keep what they had.
- **Apply to agent identities** makes agent identities, such as CI jobs and servers, wait too. It is off for a new
  project's production, because nobody may be there to approve.
- A project admin sets it. In production that takes the right to manage production access.

## What the agent sees

The agent's call is refused at once with `approval_required`, and the answer names the approval. The agent goes on with
other work, or waits with the `check_approval` tool until someone decides. After an approval it sends the same call again,
and the gateway lets it through. [HTTP relay](./http-relay.md#ask-before-a-call) has the details for a client of your
own.

After a refusal, the same call is refused for an hour without asking again. An approval that nobody answers closes after
24 hours. An agent can have 20 waiting at once.

## Approve or decline

Whoever can approve is told in the inbox and by email. Open **Agent Gateway > Agents > Approvals**, or the link the agent
shows you, read what the agent wants to do, and choose **Approve** or **Decline**.

| Held | What you see | How long an approval lasts |
|---|---|---|
| An HTTP call | The method, host, path, query, headers and body, with credentials cut out | This call once, within an hour, or calls to the same method, host and path for 15 minutes to 24 hours. A `DELETE` once only |
| A push | Each branch and tag it creates, updates or deletes, and whether it may drop commits | Once, within an hour, for exactly those commits |
| A database connection | The database, its host and the user the agent connects as | 15 minutes to 24 hours. Open connections end with it |
| An SSH login | The server and the user the agent logs in as | 15 minutes to 24 hours. Open sessions stay open |
| Cloud credentials | The role, what the credentials allow and how long they last | Once, or for 15 minutes to 24 hours. In production, once only |

In a production environment, approving a delete, a force push or cloud credentials asks for a fresh two-factor
authentication (2FA) code if you have 2FA turned on.

## Who approves

- The agent's own user approves its calls.
- When an owner or admin set a limit that asks first, or the limit is the environment's, an owner or admin approves. The
  agent's own user can only refuse.
- An agent identity has no user, so an owner or admin approves its calls.

### Choose the approvers of an environment

On the Team, Business and Enterprise plans, an owner or admin can choose who approves. In the project's **Settings**, open the
environment's menu, choose **Agent approvers**, then **Specific users and groups**. From then on:

- Every held call that uses the environment's secrets goes to them. Workspace owners and admins can always approve.
- The agent's own user can refuse a call but not approve it, even if they are one of the approvers.
- A call that combines secrets of several environments needs an approver of all of them, or an owner or admin.
- What others had approved for a while with these secrets ends, and the agent asks again.

On the Business and Enterprise plans, **Approvals a call needs** in the same window asks for up to 10 approvals, each from another user.
One refusal ends it. Such an approval lasts for the one call, or for an hour where a single call can't be approved.

Approvals of changes to secrets are apart from these: see
[Change approvals](../users-and-access/change-approvals.md).
