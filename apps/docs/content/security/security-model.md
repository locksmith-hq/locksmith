---
description: What Locksmith protects, how, and which protections prevent a leak, contain it or detect it.
nav: Security model
---

# Security model

Locksmith's promise is that an agent can do its work while no secret reaches its context, its files, its shell
history or its transcript, and that a human can see and stop anything at once. Every protection is labelled honestly
as **prevention**, **containment** or **detection**.

## Where secrets live

- **Sealed before they leave you.** The console seals a value in your browser to the environment's key, so the API
  and the database store ciphertext only. The local vault on your machine is encrypted there and opened with your
  passphrase.
- **Opened only by the gateway for agents.** Envelope encryption: each value has its own data key, wrapped by the
  environment's key, which is wrapped by a key-management service (or, self-hosted, by the install's own key in the
  `data` volume).
- **Sealed again for a job that may read.** A [service account](../reference/api-keys.md#read-secrets-with-a-key) reads
  only the secrets it was given. The gateway seals each value to a key that exists only in that one run, so nothing
  between them can open it.
- **Never shown.** The console shows names, versions and history. Secret types in the code have no `Debug`, `Display`
  or `Clone`, and are wiped from memory when dropped.

## What protects you from an agent

| Protection | Kind | What it does |
|---|---|---|
| Relay, delegation, short-lived credentials | Prevention | The agent never holds the key, so it cannot leak it. |
| Agent hooks | Prevention | Block an agent's reads of secret files and environment dumps before they run (on agents that support blocking hooks). |
| Host binding | Containment | A key is sent only to the host it belongs to. |
| Response redaction | Containment | The key and its standard encodings are removed from responses and command output. |
| Scoped, short sessions | Containment | A session has scopes and a lifetime, and can be revoked at once. |
| [Limits and approvals](../agent-gateway/limits-and-approvals.md) | Containment | From 0.2.0, a limit narrows what an agent may call, or holds a call until a user approves it. |
| Injected keys | Containment only | A key put into a command's environment can be printed by that command in another form. |
| Audit log | Detection | Every use is recorded in a hash-chained, signed log. |

## What never depends on a plan

Unlock, export, read and write are not features. No plan, failed update or licence check can block them, and no bill can
block unlock, export or read. In Locksmith Cloud,
[a renewal that is not paid](../get-started/plans.md#when-a-renewal-is-not-paid) stops writing until you pay.

## Tested against agents

Scripted attempts to get secrets out of Locksmith run on changes to the code and every night. A leak scan looks
for the usual encodings of a canary secret in the database, logs, traces and transcripts.

## Read next

- [Post-quantum cryptography](post-quantum.md)
- [Two-factor authentication (2FA)](../sign-in/two-factor-authentication.md)
- [Report a vulnerability](report-a-vulnerability.md)
