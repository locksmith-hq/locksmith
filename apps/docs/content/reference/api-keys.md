---
description: Make an API key for your own scripts and tools, choose what it may do, replace it, and revoke one you find.
nav: API keys
since: 0.2.0
---

# API keys

An API key lets a script or a tool call the [HTTP API](http-api.md) as you. You choose what it may do, where and until
when. It never does more than you may do yourself, and it stops when you leave the workspace.

A key is for managing Locksmith: projects, secret names, new secret versions, the audit log. It never returns a secret's
value: only a [service account](#read-secrets-with-a-key)'s key can be used to read one. An agent that needs to *use* a
secret goes through the [gateway](../agent-gateway/how-it-works.md), and a CI job signs in with [workload
identity](../agent-gateway/workload-identity.md).

## Make a key

1. In the console, open **User settings** and find **API keys**.
2. Select **New API key** and give it a name, an expiration date and, when you know them, the addresses it is used from
   (**IP allow-list**).
3. Choose the projects and what the key may do in each area, select **Create key**, then enter your two-factor
   authentication (2FA) code.
4. Copy the key. It is shown once: Locksmith keeps only a hash of it.

Keep the key in a secret store, and give it to your script as `LOCKSMITH_API_KEY`. Check that it works:

```bash
curl -s https://locksmith.example.com/v1/api-keys/current \
  -H "Authorization: Bearer $LOCKSMITH_API_KEY"
```

The console shows this command with your install's address. A key belongs to one workspace, so a request needs no
`X-Locksmith-Org` header.

## What a key may do

| Area | Levels |
|---|---|
| Projects | View, or change. This covers environments too |
| Secrets | View, change, or change only: save new values and see nothing |
| Agent access | View, or change, which stops agents: block one, or end its sessions |
| Agent setup | View |
| Users | View |
| Audit log | View |

Change includes view.

A key for chosen projects can have the first two areas. The others cover the whole workspace, so they need a key for all
your projects. Viewing secrets shows names, versions and dates, never a value.

Some things no key can do, whatever you may do yourself: make another key, give access, approve a request, change roles,
sign-in settings, policies or holds, or decide where a value is sent. A coding agent on your computer could read a key
you keep there, so a key of yours is never enough to reach a value.

A call the key may not make answers `403`. The gateway and the MCP addresses refuse API keys.

## Keys for a service account

Your own key stops when you leave the workspace. For a pipeline or a server, use a key of a
**service account**: it belongs to the workspace, so it goes on working whoever leaves. Owners and admins manage them.

1. Open **Administration > Service accounts** and select the account, or make one.
2. Under **API access**, select **Change access** and choose what it may do.
3. Under **API keys**, select **New API key** and copy the key. It is shown once.

The access is set on the account: all its keys have it, and so does a job that signs in with an OIDC trust. A new
account can do nothing. You choose the levels in the table above, for all projects or for chosen ones. Changing the
access counts from the next request.

- An account changes secrets in production and restricted environments only with **Change production and restricted
  secrets** ticked.
- Where a change needs approval, the account's change waits until a user approves it. The answer is `403` with the type
  `approval-required` and a `change_id`.
- **Manage agents and give access** is off until you turn it on. The account can then make and remove agent identities
  and their workload identities, give and end access, and restrict secrets. It needs all projects and **Change** on
  agent access. It never touches the agents your users connected.
- The workspace's [IP allowlist](../sign-in/ip-allowlist.md) does not cover these keys, because a pipeline rarely has an
  office address. A key works from anywhere unless you give it allowed addresses of its own, so set them when you can.
- The API access covers no secret's value. Which values the account reads is set under its secrets, below.
- Pausing the account stops its keys and signed-in jobs until you resume it. Deleting it ends them.
- Its keys last a year unless you choose less, and it can have 10. Setting a limit for users' keys, or turning them off,
  does not change them.

A CI job, a server or Terraform needs no key when its platform gives it an identity token. Add an OIDC trust to the
account, and the job trades its identity token for a 15-minute one that does what the account's keys do. On GitHub,
only a trust that names an environment changes secrets in production: a branch alone is not enough. An identity token
that was used before cannot manage agents, so get a fresh one for each run. The trust also lets the job [read the
secrets](../secrets/run-with-secrets.md) the account was given.

### Read secrets with a key

A server whose platform gives it no identity token can read the account's secrets with an API key.
[`smith run --server`](../secrets/run-with-secrets.md#on-a-server-without-an-identity-token) does it for you. The key is
traded for a 15-minute token, and each value comes sealed to a key pair that exists only in the memory of that one run.
Sending the key itself never returns a value.

- The key reads what the account was given and nothing more.
- It reads production secrets only when you tick **Read production secrets** as you make it. This cannot be changed
  later: make a new key, and revoke the old one. A replacement can read what the old key could.
- A key works for whoever copies it. Set its allowed addresses, keep it out of code, and use an OIDC trust wherever the
  platform has one. Never keep such a key on a computer where an AI agent runs.
- The audit log has every sign-in and every secret read, with the key that was used.

Making a key and changing the access need a 2FA code. The activity shows the service account, and which of its keys was
used, or which trust it signed in through.

## How long a key lasts

Every key has an expiration date of its own. It is 90 days away unless you pick another day, and never more than a year.
Your workspace may set a shorter limit. You can have 10 working keys in a workspace.

Owners and admins set the **Longest expiry** under **Administration > API keys**. When they make it shorter, they choose
what happens to keys that outlast it: the keys keep their dates, or they are shortened to the new limit. A shortened key
works for at least 7 more days, and its user gets an email. A longer limit never extends a key.

You get an email 30, 7 and 1 days before your key ends, unless you made it to last no longer than that or already
replaced it. For a service account's key, the owners and admins get it.

To change a key without stopping what uses it, open its menu and select **Replace**. You get a new key with the same
access and the expiration date you pick, and the old one goes on working for 1 day or 7 days, or ends at once.

## Revoke a key

Open the key's menu and select **Revoke**. It stops immediately and cannot be turned on again.

Anyone who finds a key can end it, without signing in:

```bash
curl -s https://locksmith.example.com/v1/api-keys/revoke \
  -H "Content-Type: application/json" \
  -d "{\"key\": \"$FOUND_KEY\"}"
```

A user's key starts with `lsuk_` and a service account's with `lssk_`, so secret scanners can recognize one.

## For admins

**Administration > API keys** lists every key of the workspace, with what each may do and when it was last used. There
you can revoke any of them, set the longest a user's new key may last, or turn users' API keys off. Turning them off
stops every user's key immediately; turning them on again brings back the ones that have not ended. A service account's
keys go on working: revoke them, or pause the account. Making, replacing and revoking a key are in
the [audit log](../agent-gateway/audit-log.md).
