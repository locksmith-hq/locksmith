---
description: Connect an MCP server to the gateway once for the workspace, and decide which agents may call which of its tools.
nav: Smith MCP
---

# Smith MCP

Smith MCP is where the gateway fronts the remote MCP servers your agents use. An owner or admin connects a server
once for the workspace, from the Smith MCP directory or by its address. Agents reach it at
`<gateway>/mcp/upstream/<slug>` and see only the tools their access rules allow. In the console, open
**Agent Gateway > Smith MCP**.

> [!NOTE]
> These work from 0.2.0: OAuth, the MCP Registry, trying an address, default access, status checks, what happens when a
> tool changes, approving held calls, server requests, questions and skills.

## Connect a server

Choose **Add server**. The panel opens on the popular servers, then lists the directory by category (developer tools,
data and analytics, payments, productivity, AI and automation), with a search box.

- **From the directory.** Pick a server to see what it does, who publishes it, how the gateway signs in to it and its
  links, then choose **Connect**. Its address is filled in, and a server that offers [OAuth](#sign-in-with-oauth) starts
  on it. Choose **Header** for one key everyone shares: name the header, its value and the secret that fills it. Where
  the server works without a key, such as Context7 or Hugging Face, tick **Connect without an auth header**. You can
  switch later on its Settings tab.
- **From the MCP Registry.** After the curated list come the remote servers of the official MCP Registry, a page at a
  time: choose **Show more**, or search all of them by name (at least 3 characters). Locksmith reads the registry
  through the gateway, or from the API when there is none, and sends it only the words you search for. If the registry
  can't be reached, the panel shows the servers the API copied on its last daily read. Locksmith has not reviewed these:
  each is marked **From the MCP Registry**, with its publisher, whether the registry verified their domain or GitHub
  account, when its entry was last updated and a link to its source. A server its publisher gave up is marked
  **Deprecated**, with what they say about it. **Show tools** asks a server that needs no sign-in for its tools before
  you connect it. Connect tries the address and fills in a custom server with its address, sign-in and logo. Set
  `LOCKSMITH_MCP_REGISTRY=0` to turn all of this off; an install without internet shows the curated list only.
- **Paste an address.** Paste a server's `https` address in the search box and choose **Try this address**. The
  gateway connects with no credential and reports how the server signs in: no sign-in (with the tools it offers), a
  key, or OAuth. A directory server opens its own page; anything else opens the form with its
  name, slug, sign-in, and the header and logo the MCP Registry lists for that address. The try is in the audit log.
- **Custom server.** Give it a name, a slug (lowercase letters, digits and dashes, unique in the workspace) and its
  `https` address.

**Connect** tests the server before it is saved: the gateway signs in with the credential, runs MCP `initialize` and
lists the server's tools. The server is saved only if that works, and its tools then wait on the Tools tab for review.
If it fails, nothing is saved and the panel says why: the address can't be reached, the server refused the credential,
wants an OAuth sign-in and got another one, or answered with an error, the address does not answer as an MCP server, or
the address is private and this gateway may not reach it. A new address or credential on a saved server is tested the
same way before it is saved. Every test is in the audit log (`mcp.server_checked`), failed or not, since the gateway
sent the credential. Connecting needs the gateway (`LOCKSMITH_GATEWAY_URL` on the API).

Each server shows a logo beside its name. A directory server shows its company's logo. For a custom server, an admin
can upload a PNG, JPEG or WebP image when connecting it or later on its Settings tab; without one, the console shows
its initials.

A server that takes a key uses one secret from your vault, sent in a header the gateway fills from a
template such as `Bearer {secret}`. The gateway opens that secret and adds the header to each request it forwards;
the agent never receives the value, and nothing in the agent's MCP file holds it. A secret is the credential of at
most one server. The server uses the secret's newest version, so a new value reaches it within seconds. If the secret
is deleted, the server serves nothing until you pick another.

## Sign in with OAuth

Most MCP servers let each user sign in with their own account at the vendor. With **OAuth**, nobody pastes a key:

1. An owner or admin chooses **Sign in with** the server's name on the form's **Sign-in** step, and approves Locksmith
   in the vendor's window. That is the admin's own first account, and the server is then tested with it.
2. The admin sets the [default access](#set-the-default-access) and adds rules that say who may use which tools.
3. Each user with access opens the server and signs in once on its **Accounts** tab. A user no rule or default gives
   access to sees **No access** and cannot sign in.
4. A user's agents use that user's account, and nobody else's. An agent whose user has not signed in is told to ask
   them to.

Signing in gives an agent no tools by itself: the access rules still decide which ones it may call. The gateway keeps
the tokens sealed, renews them and adds them to each request it forwards. Agents never receive them.

**Several accounts.** Choose **Add account** to connect another one, such as Work and Personal, and give each a name.
Agents use the account marked **Default**. Under **Your agents** you can pick another account for one agent. An
account can be renamed, made the default or disconnected. You see and change only your own accounts. When a vendor ends
a sign-in, the account shows **Sign-in needed**: choose **Sign in again**.

**Nothing to register.** Locksmith registers itself with the vendor when the vendor allows it. GitHub does not, so
Locksmith signs users in with a GitHub App of its own. That app reaches only the repositories you pick: after signing
in, select **Choose repositories** and install it on your account or organization. An organization may ask an owner to
approve the install. To change the choice later, use **Choose repositories** in the account's menu.

**An app of your own.** An admin who prefers their own app at the vendor selects **Use your own app** while adding the
server, registers an app there with the redirect URI shown, and enters its client ID and client secret. The browser
seals the client secret before it is sent. Some vendors take no registration and Locksmith has no app there; the form
then asks for one. So does a self-hosted install with no GitHub App for this
([`LOCKSMITH_MCP_OAUTH_GITHUB_CLIENT_ID`](../self-hosting/settings.md)).

An agent identity belongs to no user, so it has no account to use: connect its server with a secret in a header.
OAuth works for servers on the public internet, not for private addresses. The gateway needs its public address
(`LOCKSMITH_GATEWAY_PUBLIC_URL`) for the vendor to send users back to.

## Turn a server off

Turning a server off hides all its tools from every agent at once, whatever the rules say. The rules stay.

## Status

Each server shows a status in the list and on its page:

| Status | Meaning |
|---|---|
| Connected | The last check reached the server, signed in and listed its tools. |
| Reconnect required | The server refused the credential, or an account's sign-in ended, or the credential's secret was deleted or cannot be opened: set another on the Settings tab. |
| Needs attention | The last check could not reach the server, sign in or list its tools. Its page says why. |
| Disabled | The server is off, so agents get none of its tools. |
| Not checked | Added before checks were kept, and not checked since. |

**Last used** in the list is when an agent last called one of the server's tools or loaded one of its skills. Refused
calls, tool lists and checks don't count.

The gateway checks every server that is on once a day. An agent listing a server's tools through the gateway also counts
as a check that worked. Owners and admins can choose **Check now** on its page to update its status. Each check is in
the audit log. While agents or changes are paused in the workspace, the daily check waits and sends no credential.

When agents that have access to a server keep failing to reach it, the server is **disconnected**: its page says
since when, in your time zone, and what went wrong, and owners and admins are told in the inbox and by email. A call
fails to reach a server when the connection fails, the server takes too long, or it answers with HTTP status 499 or
above. One error never alerts anyone: a server is disconnected only when at least 3 calls failed over at least a
minute, with no more than 10 minutes between failures, and they were at least half of the calls in that time. A
tool's own error, a refused credential, an OAuth sign-in and an agent the rules keep away from the server don't
count. A **Check now** that fails shows why on the page but doesn't alert anyone.

A server can also keep refusing its own credential, for example when the vendor's token expired or was revoked. That is
separate from your agents' sign-in to Locksmith, which still works. When calls keep failing that way, by the same counts
as above, owners and admins are told that the server refused its credential, with a link to the server's **Settings** to
renew it, and agents are told the server's credential needs renewing. Locksmith doesn't know when a vendor's token ends,
so it tells you when the vendor starts refusing it. When an agent's call, its tool list or **Check now** works again,
owners and admins are told it is connected again. A server that keeps dropping out sends at most one disconnect alert
every six hours.

## Review each tool's operation

The gateway records the tools a server offers the first time an agent lists them. Each tool starts **not reviewed**.
On the server's **Tools** tab, each one has an operation: **Query** (only reads), **Mutation** (creates or changes
things) or **Delete** (deletes things, or can't be undone). It starts from the hints the server sends about its own
tools, or as **Not set** when they don't settle it. The hints are only the server's word, so click **Confirm**, or
pick another operation, to review the tool.

## When a tool changes

A server can change a tool after you reviewed it. The gateway notices three kinds of change each time an agent lists
the server's tools:

| Change | What counts |
|---|---|
| Description | The text agents read about the tool is different |
| Breaking schema change | A parameter was removed, became required, or takes another type or fewer values. A new parameter that need not be sent doesn't count, and neither does a parameter's reworded description |
| Server hints | A read-only or destructive hint was changed, added or removed |

By default each of them holds agents' calls to that tool until someone reviews it again: a call the rules allow needs
approval instead, on plans with approvals, and on other plans the tool is hidden. The tool keeps its operation. On the
**Tools** tab, click **Review** on its row to see what the server changed, then confirm its operation or pick another
one. A tool the rules hide stays hidden.

Owners and admins choose this on the server's **Controls** tab, under **When a tool changes**. For each kind of change,
pick **Hold calls** or **Keep running**. To treat some agents differently, add a change exception for one agent, one
user's agents, a group's agents (Team plan), a project's agents, all users' agents or all agent identities. The most
specific exception decides for an agent, in the same order as access rules. When two at one level disagree, the calls
are held.

- A held change also holds the agents of owners and admins. They can review the tool, which ends the hold.
- An approval given before the change doesn't cover calls after it.
- A changed skill always waits for a review, whatever these settings say.

## Set the default access

A server's **Access** tab starts with its **Default access**: what agents get on a reviewed tool that no rule covers. It
is set apart for **Users' agents** and for **Agent identities**, and for **Queries**, **Mutations** and **Deletes**:

- **Allowed**: the agent calls the tool.
- **Needs approval**: each call waits for a user (Enterprise plan).
- **Hidden**: the agent doesn't see the tool.

The form that connects a server suggests **Allowed** for the queries of users' agents and **Hidden** for everything else.
Choose **Change defaults** to change it later: before you save, it lists the agents that gain or lose a tool. A tool that
nobody reviewed stays hidden, whatever the defaults say.

## Write access rules

A rule gives some agents something other than the default access. The console calls it an exception. On the **Access**
tab, choose **Add an exception**:

| Part | Choices |
|---|---|
| For | An agent; a user's agents; a group's agents (Team plan); a project's agents; all users' agents; all agent identities; every agent |
| Tools | **By kind** (queries only, queries and mutations, or everything, including deletes); **Specific tools**; **All tools**, including ones nobody reviewed and ones the server adds later |
| Effect | **Allow**; **Needs approval**: the agent sees the tool, and each call waits until a user approves it (Enterprise plan); **Deny**: the tool is hidden |

A deny always wins. An owner or admin can clear **Always deny, even where a more specific exception allows**, so that a
rule for a user or an agent can still open some of those tools. A rule can also expire on a date and carry a reason.

## How a decision is reached

For one agent and one tool:

1. A server that is off hides the tool.
2. A deny that always wins hides it, whatever else matches.
3. Otherwise the most specific level with a covering rule decides: the agent itself, then its user, then a group or
   project, then all users' agents or all agent identities, then every agent.
4. Within that level, a rule that names the tool beats a rule by kind, which beats an all-tools rule. With the same
   kind of rule, deny beats needs approval, which beats allow.
5. With no covering rule, the default access decides.
6. A tool that no rule covers and the default hides is open to an agent whose
   [access request](../secrets/access-requests.md) was approved, up to the kind of tools it asked for.
7. An allowed tool that [changed since its review](#when-a-tool-changes) needs approval, unless the server's settings
   keep it running.

A rule by kind never covers a tool that nobody reviewed: "Queries only" means reviewed queries. A rule that a project's
admin wrote stays within what the server lets project admins allow now. If a tool is reviewed again above that, or an
admin lowers it, the rule stops covering the tool. Its denies always hold. For an agent that a user connected, a rule on
the agent itself can only narrow what its user gets, never widen it. The one exception is an approved access request,
which opens tools for that agent alone and always ends.

## Approve held calls

> [!NOTE]
> Approving held calls is part of the Enterprise plan. On other plans a tool that needs approval is hidden.

When a rule says **Needs approval**, the agent still sees the tool, but its call is held. MCP clients give up long
before anyone answers, so the gateway refuses the call at once with a plain answer the agent can pass on, and opens
a request for its user:

- Owners, admins and the server's stewards are told in the inbox and by email, and decide on **Smith MCP >
  Requests**. They see the agent, the tool and a preview of the call's arguments, with values that look like secrets
  masked. Nobody decides on their own agent's call.
- **Approve**, then **This call only**, lets the same call, with the same arguments, through once within 24 hours.
- **Approve**, then **This tool for a while**, lets the agent call that tool freely for 1 to 24 hours (1 by default).
- **Decline** tells the agent no. The same call is refused for an hour without asking anyone again.
- A request nobody answers ends after 24 hours. The next call asks again.
- The same call while a request is open joins it, so nobody is asked twice.

The agent's user is told the answer. The agent tries the call again, and the gateway lets it through when it was
approved. An agent can have at most 20 requests open at once.

A rule never holds owners' and admins' own agents: they could change the rule themselves, so a call that needs approval
runs for them. A tool that [changed since its review](#when-a-tool-changes) does hold them. An agent identity has no
user to ask for it, so its held call is refused.

When the agent's client can open links (MCP 2026-07-28 or later), the held call shows its user a link to the request
instead, once. Coming back while the request still waits gets the plain answer above.

These approvals are the server's own. An agent's [limits](limits-and-approvals.md) can refuse it every MCP server, but
they never hold a tool call.

## Ask for a server to be connected

> [!NOTE]
> Server requests are part of the Enterprise plan. [Asking for access](../secrets/access-requests.md) to a server that is
> already connected works on every plan.

A user who misses a server opens **Smith MCP > Requests** and chooses **Request a server**. Owners and admins are told,
and approve or decline it there. After an approval, an owner or admin connects the server and chooses **Mark connected**
on the request, so that whoever asked hears that it is ready.

A request closes after 30 days with no answer. **Request settings** changes that to 1, 7, 14 or 90 days, or never.

## Questions from a server

A server on MCP 2026-07-28 or later can ask the agent's user something in the middle of a tool call: pick a
repository in a form, or open a link to sign in. Smith MCP passes the question to the agent's client and the answers
back, when the client says it can show them:

- Forms are passed on. A form that asks for a password, token, key or card number is refused, and so is an answer that
  holds the server's stored credential.
- Links are off. Turn them on in the server's **Settings** under **Questions to the user**, with the hosts they may
  open (`auth.example.com`, or `*.example.com` for every name under it).
- Each answer comes back sealed to the same call, agent and arguments, for 5 minutes. The access rules run again on
  every round.
- Every question and answer is in the [audit log](audit-log.md) as counts and a link's host, never the words or the
  answers.

A client on an older MCP version, or one that did not say it takes questions, gets the call's answer as before.

## Skills from a server

A server on MCP 2026-07-28 or later can offer skills: instructions and files an agent loads when a task needs them.
Smith MCP passes them on, checked:

- Each skill is decided by the server's access rules like a tool: a rule names it as `skill.<name>`. A skill is read
  only, so a rule allows or hides it; it is never held for approval. The server's **Skills** tab lists them, and you
  review each one there as you would a tool. A new version of a skill keeps its operation, but is hidden
  until it is reviewed again.
- An agent reads only the files an allowed skill lists, inside that skill's own folder. Each file must be the size and
  digest the list says, or it is refused. A file that holds the server's stored credential is withheld whole. Skills are
  never edited.
- At most 100 skills per server, 512 files per skill, 512 KB per file and 16 MB per skill. Skills whose files change
  without digests are served only with **Dynamic skills** on in the server's settings.
- Loads and file reads are in the [audit log](audit-log.md), never their content. The server's other resources are not
  offered.

Locksmith's own skills come from the Agent Gateway MCP (`/mcp`), never from Smith MCP. A server's skill named
`locksmith` or starting with `locksmith-` is never offered, so no server can pass one off as Locksmith's own.

## Who may change what

| Who | What |
|---|---|
| Owners and admins | Everything: connect, edit and delete servers, review tools, write any rule. |
| The server's stewards (Enterprise plan) | Turn it on or off, review its tools, set its default access and its settings for changes and questions, write its rules, and answer its requests. |
| A project's admins | Rules for their own project, up to **Project admins may allow** in the server's **Settings**: nothing, queries only, queries and mutations, or everything, including deletes. A deny is always allowed. |
| A member | Needs approval or deny rules on an agent they connected, and removing such a rule they added. Anyone can [ask for access](../secrets/access-requests.md) to a server, for themselves or through their agent, on every plan. |

To choose stewards, open the server's **Settings** and pick a group under **Stewards**. A steward who is a member answers
requests in the console and does the rest through the [HTTP API](../reference/http-api.md): the console shows those
controls to owners and admins.

## Who sees what

Owners, admins and a server's stewards see all of its rules and how its credential is set up. Everyone else sees the
servers, their status and their tools, but only the rules that cover them: rules for everyone, for every user's
agents, for them, their groups, their projects and the agents they connected. They don't see which secret a server
uses or its header.

## See access across servers

A server's **Access** tab says who may use that one server. These answer the questions that span every server, with the
same rules and the same evaluator the gateway uses:

| Where | What it shows | Who sees it |
|---|---|---|
| **Smith MCP > Access map** | Every agent against every server: how many tools it calls freely, how many need approval, or no access. Pick a project to see only its agents. | Owners and admins |
| An agent's panel (**Agents**, then the agent) | Each server the agent reaches and the tools it may call there now. | Owners and admins, the agent's user, and members of its projects |
| **Smith MCP > My access** | Your agents against every server, and the rules that name you, a group you are in, or one of your agents. | Everyone, for their own |
| A project's **MCP tools** tab | The rules that name the project, and the project's agents against every server. | Anyone with a role on the project |
| **Smith MCP > Tool calls** | Each tool call agents made: the agent, server and tool, whether it ran, was held for approval or was refused, and why. Filter by agent, server or result. | Owners and admins see every call; a member sees their own agents' and their projects' |

The API behind them is `GET /v1/mcp-access/agents/{agent_id}`, `GET /v1/mcp-access/map` (with `project_id` or
`mine=true`) and `GET /v1/mcp-rules` (with `project_id` or `mine=true`). Tool calls are the `mcp.upstream_call` and
`mcp.upstream_outcome` events in the [audit log](audit-log.md).

## When something fails

The gateway fails closed. If it cannot read a server's rules, the agent is answered as if the server did not exist.
A tool it cannot decide is hidden, and a call it cannot record in the [audit log](audit-log.md) is refused. Every
call and every refusal is audited, without its arguments or results.
