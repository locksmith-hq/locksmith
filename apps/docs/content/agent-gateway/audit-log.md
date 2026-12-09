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

## In the console

**Activity** shows the log, split by area: secrets, agent gateway, and workspace administration. Each project and
each agent session has its own view, and you can filter by who acted and when.

## On your machine

The local vault keeps its own ledger.

```sh
smith audit ls             # recent events (identifiers only, never values)
smith audit verify         # check the chain
smith audit verify --full  # also re-derive every MAC from the recovery phrase
```
