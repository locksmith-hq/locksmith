---
description: Make an API key for your own scripts and tools, choose what it may do, replace it, and revoke one you find.
nav: API keys
---

# API keys

An API key lets a script or a tool call the [HTTP API](http-api.md) as you. You choose what it may do, where and until
when. It never does more than you may do yourself, and it stops when you leave the workspace.

A key is for managing Locksmith: projects, secret names, new secret versions, the audit log. It never returns a
secret's value. An agent that needs to *use* a secret goes through the
[gateway](../agent-gateway/how-it-works.md), and a CI job signs in with
[workload identity](../agent-gateway/workload-identity.md).

## Make a key

1. In the console, open **User settings** and find **API keys**.
2. Select **New API key** and give it a name, an end and, when you know them, the addresses it is used from.
3. Choose the projects and what the key may do in each area, then enter your two-factor authentication (2FA) code.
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
you keep there, so a key is never enough to reach a value.

A call the key may not make answers `403`. The gateway and the MCP addresses refuse API keys.

## How long a key lasts

Every key has an expiration date of its own. It is 90 days away unless you pick another day, and never more than a year.
Your workspace may set a shorter limit. You can have 10 working keys in a workspace.

Owners and admins set the longest expiry under **Administration > API keys**. When they make it shorter, they choose
what happens to keys that outlast it: the keys keep their dates, or they are shortened to the new limit. A shortened key
works for at least 7 more days, and its user gets an email. A longer limit never extends a key.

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

Every key starts with `lsuk_`, so secret scanners can recognize one.

## For admins

**Administration > API keys** lists every user's keys, with what each may do and when it was last used. There you can
revoke any of them, set the longest a new key may last, or turn API keys off. Turning them off stops every key
immediately; turning them on again brings back the ones that have not ended. Making, replacing and revoking a key are in
the [audit log](../agent-gateway/audit-log.md).
