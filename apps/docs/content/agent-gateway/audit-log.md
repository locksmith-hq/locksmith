---
description: Every use of a secret and every change to access, in an append-only, hash-chained log you can verify.
nav: Audit log
---

# Audit log

Locksmith records every use of a secret and every change to who may use what. Each record names who acted (a user or
an agent, and its session), what they did and when. Records hold identifiers, never values.

## Tamper-evident

The log is append-only and hash-chained: each record includes the hash of the one before it, so a record that is
removed, reordered or changed breaks the chain. The server also signs checkpoints of the chain, with a classical and a
post-quantum signature together, so a copy of the log can be checked against them later.

## Send it to your SIEM

With the Business or Enterprise plan, the log streams to Splunk, Datadog, Elastic or a webhook as it is written, signed and in
order. See [Audit streaming](../self-hosting/audit-streaming.md).

## In the console

**Activity** shows the log, split by area: **Secret Management**, **Agent Gateway** and **Administration** each have
their own. Each project and each agent session has its own view, and you can filter by who acted and when. Owners and
admins see every event. A member sees the events of the projects they can open, those about them and those about their
own agents.

**Export**, on **Administration > Activity**, saves the log as a file on every plan.

## Check the server's copy

A workspace owner or admin can copy the workspace's log and check it on their own machine, with `locksmith-audit`.
Each [release](../reference/releases.md) from 0.1.1 attaches it for macOS and Linux as
`locksmith-audit-<target>`, next to the `smith` binaries (for example `locksmith-audit-aarch64-apple-darwin`), and
`manifest.json` lists its SHA-256. On 0.1.0, build it from the tag:

```sh
cargo install --locked --git https://github.com/locksmith-hq/locksmith --tag v0.1.0 locksmith-audit
```

Then copy and check the log:

```sh
export LOCKSMITH_TOKEN=...   # a sign-in token of an owner or admin
locksmith-audit pull --url https://locksmith.example.com --dir ./audit-copy
```

`pull` copies every record (`GET /v1/audit/ledger`), then recomputes the chain and checks it against the server's
signed checkpoints. It prints the checkpoint key it used and that key's SHA-256 fingerprint: compare it with the one
your operator publishes, or pin the key with `--config` so a server that signs with another key fails. Run it again
later and it goes on from the copy; a server whose log no longer extends the copy is refused. The exit status is 0
when the copy checks out, 1 naming the first record that does not, and 2 when the check could not run.

> [!SELF-HOSTED]
> From 0.1.1 the server image has it too, at `/usr/local/bin/locksmith-audit`, for a quick check on the host:
> `docker compose exec -e LOCKSMITH_TOKEN locksmith locksmith-audit pull --url http://localhost:8080 --dir /data/audit-copy`.
> The copy then sits in the install's own `data` volume, so keep the independent copy on another machine.
> `pull` needs no database login. To check every workspace straight from the database instead
> (`locksmith-audit verify --db`), turn on the verifier's login first: see
> [Database roles](../self-hosting/database-roles.md#check-the-audit-ledger-from-the-database).

`GET /v1/audit/status` shows the latest checkpoint with its signature and the exact bytes signed, and the key the
install signs with when it knows it (an install that signs through an outside key service leaves the key out: the
operator publishes it).

## On your machine

The local vault keeps its own ledger.

```sh
smith audit ls             # recent events (identifiers only, never values)
smith audit verify         # check the chain
smith audit verify --full  # also re-derive every MAC from the recovery phrase
```
