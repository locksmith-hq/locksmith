---
description: Run a command with a project's secrets in its environment, with its output redacted.
nav: Run with secrets
---

# Run with secrets

`smith run` starts a command with the project's secrets in its environment, so nothing has to be written to a `.env`
file. Anything the command prints that matches a secret is redacted.

On its own it reads the local vault on your computer. With `--server`, from 0.2.0, it uses the secrets of a Locksmith
server: [in your terminal](#in-your-terminal-without-the-values), or
[in a CI job or on a server](#in-a-ci-job-or-on-a-server).

```sh
smith run -- npm run dev
smith run --env staging -- ./migrate.sh
```

Use `--only KEY1,KEY2` to inject fewer keys, and `smith run --explain` for the security model of `run`.

The repository's `.locksmith.toml` says which project and environment to use, and its `keys` list says which secrets
a command gets. `smith init` writes it, with the keys of the `.env` it imports into your workspace: those are used with
[`smith run --server`](#in-your-terminal-without-the-values). `smith init --binding-only` writes only that file. Add a
key's name to the list when you add a secret the command needs:

```toml
project = "default"
env = "development"
keys = ["DATABASE_URL", "STRIPE_KEY"]
```

## See which keys a command gets

`smith env-template` prints a `KEY=` line for every key the binding gives, with names only and never values. Use it
to write an `.env.example`:

```sh
smith env-template > .env.example
```

## In your terminal, without the values

Signed in to a Locksmith server, `smith run --server` gives a command working access to the server's secrets without
handing it one:

```sh
smith login --user --control-plane-url https://locksmith.example.com
smith run --server --project shop --env development -- npm run dev
```

For each secret the command gets two variables: the secret's own name holds a placeholder, and `<NAME>_BASE_URL` holds
a local address to use in place of the service's. `smith` passes each call to the gateway, which adds the real value.
A service `smith` knows also gets the variable its own library reads, such as `OPENAI_BASE_URL`, so many programs work
unchanged. For the others, point the library at the address yourself.

- An AI agent on your computer can use the access while the command runs, as you can, but it finds no value to read.
- The calls are made as an agent of yours named **Terminal**. It can use what you can use, and you see its calls,
  limit it or pause it under **Agents**.
- Only the command and the processes it starts can use the address.
- With more than one workspace, name one with `--org`.

`smith` names each secret it leaves out, and why. These do not work this way:

| Secret | Use instead |
| --- | --- |
| Signing and encryption keys, and anything else the program computes with | Nothing yet: the program needs the value |
| Database passwords | [Databases](../agent-gateway/git-databases-and-aws.md), on a self-hosted gateway |
| AWS keys and roles | `smith aws setup` |
| Google Cloud roles | `smith gcp run` |
| SSH keys | `smith ssh` |

A secret needs a [binding](../agent-gateway/http-relay.md) that names its service. The gateway takes requests up to 1
MB and answers up to 10 MB. It gives an answer when it is whole, so streamed answers arrive at their end, and it ends
a call that takes longer than 30 seconds: a long model answer fails with a `502`.

## In a CI job or on a server

With a trust, `smith run --server` reads the secrets' values from the Locksmith server. The job signs in as
a **service account** with its platform's identity token, so there is no stored secret:

```sh
export LOCKSMITH_CONTROL_PLANE_URL=https://locksmith.example.com
export LOCKSMITH_TRUST=lst_...   # not a secret
smith run --server --project shop --env production -- ./deploy.sh
```

Owners and admins make service accounts in **Administration > Service accounts**. An account belongs to no platform:
give it a name and its secrets, then add an OIDC trust for each job that uses it, on GitHub, GitLab or any other
issuer. Each trust shows the lines to add to its job. With a [GitHub connection](sync-to-other-systems.md), you
pick the repository and its environment from a list.

- On GitHub Actions the job needs `permissions: id-token: write`. Elsewhere, put the identity token in
  `LOCKSMITH_IDENTITY_TOKEN`, or its file's path in `LOCKSMITH_IDENTITY_TOKEN_FILE`. It must be made for the audience
  the trust shows. The command gets neither variable.
- The `keys` list of `.locksmith.toml` or `--only` names the secrets. Without either, the command gets every secret of
  the environment the account was given. Name them in a CI job. When you don't, `smith` leaves out names that make
  programs run other code, such as `PATH` or `NODE_OPTIONS`, but no such list can be complete.
- It is all or nothing: when the account may not read one of the named secrets, the command does not start.
- With `--files`, each variable holds the path of a file with the value. The files are in a private folder that is
  removed when the command ends.
- Each identity token reads once. On a platform that gives a job one token, put the commands in one script.

Everything that runs inside the command can read the values, so run an AI agent in a job of its own. `smith` refuses
to read from the server when it sees that an agent started it.

### On a server without an identity token

A plain server, or a CI service without OIDC, can use an [API key](../reference/api-keys.md#read-secrets-with-a-key) of
the service account instead of a trust:

```sh
export LOCKSMITH_CONTROL_PLANE_URL=https://locksmith.example.com
export LOCKSMITH_API_KEY=lssk_...   # a secret: keep it in the server's own secret store
smith run --server --project shop --env staging -- ./start.sh
```

The key reads production secrets only if it was made with **Read production secrets**. The command doesn't get the
variable, but code that runs as the same user may find the key where the server keeps it. With both set, `smith` uses
the trust.

## Inside an agent session

When an agent runs `smith run` inside a [session](../agent-gateway/sessions.md), the command runs through the daemon
and gets only the keys the session allows. Keys marked for the HTTP relay are never injected: the command gets an
opaque `lsk_` token instead, which works only through the relay and only for its hosts.

> [!WARNING]
> A key injected into a command's environment reaches a process that could print it in another form. Inject only what
> a trusted command needs, and let agents use everything else through the relay.
