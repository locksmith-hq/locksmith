---
description: Let agents push to private Git hosts, query databases and call AWS without holding a token, password or access key.
nav: Git, databases and AWS
---

# Git, databases and AWS

## Git

`smith git setup` routes Git for your private hosts through Locksmith, so the agent pushes and pulls without a Git
token. It adds one `include.path` line to your Git config (the repository's, or your global one outside a
repository).

```sh
smith git setup
smith git status     # the forwarder's port, its include file and where it is installed
smith git teardown   # remove what setup added
```

`smith gh -- <args>` runs the GitHub CLI with a token that only `gh` sees, and redacts its output.

## Databases

`smith db connect <name>` opens a password-less local endpoint for a database named in `.locksmith.toml`
(`[db.<name>]`), inside a session, and prints its address, or runs a command with `DATABASE_URL` and the client's
usual variables pointing at it.

```sh
smith db connect app -- psql
```

With `--gateway <host>`, `<name>` is a [dynamic secret](../secrets/dynamic-secrets.md) on a self-hosted gateway, or one
of its Postgres bindings. The command gets the agent's own short-lived token as its password; the database password
never leaves the gateway.

> [!WARNING]
> The agent can run anything the database role allows. Bind a least-privilege role.

## AWS

| Command | What it does |
|---|---|
| `smith aws creds --contained -- <cmd>` | Runs a command with 15-minute STS credentials that only that process sees. |
| `smith run --aws <profile> -- <cmd>` | Gives the command dummy credentials; Locksmith signs its AWS calls with the real ones. |
| `smith aws setup` | Adds a keyless AWS CLI profile whose credentials come from the gateway (`credential_process`). Writes no key. |
| `smith aws teardown` | Removes that profile. |

Credentials from the gateway need a grant that allows delegation and a binding that allows issuing them. The
credentials are visible to the process that receives them for their lifetime, so keep it short.
