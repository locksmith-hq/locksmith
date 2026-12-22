---
description: Run a command with a project's secrets in its environment, with its output redacted.
nav: Run with secrets
---

# Run with secrets

`smith run` starts a command with the project's secrets in its environment, so nothing has to be written to a `.env`
file. Anything the command prints that matches a secret is redacted.

```sh
smith run -- npm run dev
smith run --env staging -- ./migrate.sh
```

Use `--only KEY1,KEY2` to inject fewer keys, and `smith run --explain` for the security model of `run`.

The repository's `.locksmith.toml` says which project and environment to use, and its `keys` list says which secrets
`smith run` injects. `smith init` writes it, with the keys of the `.env` it imports; `smith init --binding-only`
writes only that file. Add a key's name to the list when you add a secret the command needs:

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

## Inside an agent session

When an agent runs `smith run` inside a [session](../agent-gateway/sessions.md), the command runs through the daemon
and gets only the keys the session allows. Keys marked for the HTTP relay are never injected: the command gets an
opaque `lsk_` token instead, which works only through the relay and only for its hosts.

> [!WARNING]
> A key injected into a command's environment reaches a process that could print it in another form. Inject only what
> a trusted command needs, and let agents use everything else through the relay.
