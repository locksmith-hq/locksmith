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
- **Opened only by the gateway.** Envelope encryption: each value has its own data key, wrapped by the environment's
  key, which is wrapped by a key-management service (or, self-hosted, by the install's own key in the `data` volume).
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
| Injected keys | Containment only | A key put into a command's environment can be printed by that command in another form. |
| Audit log | Detection | Every use is recorded in a hash-chained, signed log. |

## What never depends on a plan

Unlock, export, read and write are not features. No plan, bill, failed update or licence check can block them.

## Tested against agents

Scripted attempts to get secrets out of Locksmith run on every change, and live agents try on a schedule. A leak scan
looks for every encoding of a canary secret in the database, logs, traces and transcripts.

## Read next

- [Post-quantum cryptography](post-quantum.md)
- [Two-factor authentication (2FA)](../sign-in/two-factor-authentication.md)
- [Report a vulnerability](report-a-vulnerability.md)
