---
description: Send the workspace's audit log to your SIEM or a webhook, signed, in order, with nothing missed.
nav: Audit streaming
plans: [business, enterprise]
---

# Audit streaming

Locksmith sends every record of the workspace's [audit log](../agent-gateway/audit-log.md), and its signed checkpoints,
to your SIEM or to a webhook. Records arrive within a minute or two, in order, and a destination that was down gets
everything it missed once it is back.

In Locksmith Cloud, once it opens, it is part of the Business and Enterprise plans and there is nothing to install: start
at [step 2](#2-save-the-destinations-token-as-a-secret).

On your own server you need:

- the [Enterprise image and a licence](enterprise.md);
- 0.1.1 or later. On 0.1.0 the Enterprise image saves destinations but never sends a batch;
- a destination that the gateway reaches over **https**;
- a signing key, to sign each batch (recommended, see below).

## 1. Give the install a signing key

The install signs each batch, and each security webhook, with one key made from a seed you choose:
`LOCKSMITH_SECURITY_HOOK_SEED`, 64 hex characters. Keep it with your other install secrets and back it up: the same
seed gives the same key, so receivers keep trusting batches after a restore.

Make a seed and add it to the server in `compose.override.yaml`:

```sh
openssl rand -hex 32
```

```yaml
services:
  locksmith:
    environment:
      LOCKSMITH_SECURITY_HOOK_SEED: ${LOCKSMITH_SECURITY_HOOK_SEED}
```

Put the value in `.env` as `LOCKSMITH_SECURITY_HOOK_SEED=...`, then run `docker compose up -d`. The server logs the
key's id at start.

Without a seed, or with a value that is not 64 hex characters (the server logs an error and runs as if it were
unset):

- batches go out unsigned, and the console says "This install does not sign batches yet". The records still chain to
  signed checkpoints, so a gap or an edit still shows, but a receiver cannot tell your batches from someone else's;
- security webhooks are kept but not sent.

## 2. Save the destination's token as a secret

Splunk, Datadog and Elastic need a token. Save it as a secret in any project and environment, as you save any other:
it is sealed in your browser, and the server never sees it. The gateway adds it to each batch as it sends, always
the newest version, so rotating the token is a new version of that secret.

A webhook can take a secret too, or none.

## 3. Add the destination

Sign in as an owner or admin, open **Administration > Activity** and choose **Audit streaming** at the top of the page
(in 0.1.1 it is under **Administration > Settings > Audit**). Choose **Add a destination**, give it a **Name**, a
**Kind** and an **Address**, pick the **Token**, then **Add destination**:

| Kind | Address | Token sent as |
|---|---|---|
| Splunk (HTTP Event Collector) | your HEC endpoint, such as `https://splunk.example.com:8088/services/collector/raw` | `Authorization: Splunk <token>` |
| Datadog logs | your logs intake, such as `https://http-intake.logs.datadoghq.com/api/v2/logs` | `DD-API-KEY: <token>` |
| Elastic | the bulk address of an index, such as `https://elastic.example.com:9200/locksmith-audit/_bulk` | `Authorization: ApiKey <token>` |
| Webhook | any `https://` address that takes newline-delimited JSON | a header you name (default `Authorization: Bearer <token>`), or nothing |

Datadog and Elastic work from 0.2.0: 0.1.1 sends them plain lines, which they refuse.

A workspace keeps up to five destinations. Each new one starts from the first record of the log. Your own server
sends every minute, starting a minute after it starts. Locksmith Cloud sends about a minute after something is logged.

On your own server, a destination on your own network must be in `LOCKSMITH_INTERNAL_HOSTS` (see
[Internal services](internal-services.md)); the gateway refuses any other private address.

## What a batch looks like

Each batch is an HTTPS `POST` with `Content-Type: application/x-ndjson`: one JSON object per line, one line per audit
record and one per signed checkpoint, in `seq` order. A batch holds at most 500 records or 1 MiB.

Two kinds wrap those lines in the shape the destination takes:

- **Elastic:** a `create` action goes before each line, with an `_id` that makes a repeated line a duplicate.
- **Datadog:** a JSON array (`application/json`) with the line, unchanged, as each entry's `message`.

Delivery is at least once. A destination's place in the log moves on only after it answers `2xx`, so after a timeout
the same records can arrive again: de-duplicate by `seq`.

With a signing key, each batch carries:

| Header | Value |
|---|---|
| `Locksmith-Signature` | base64 of an Ed25519 signature followed by an ML-DSA-65 signature |
| `Locksmith-Signature-Algorithm` | `ed25519+ml-dsa-65` |
| `Locksmith-Key-Id` | `security-hook:` and 16 hex characters |
| `Locksmith-Timestamp` | when the batch was sent, in Unix seconds |

Both signatures are over the same message:

```text
locksmith.audit-stream.v1\n<timestamp>\n<body>
```

Trust a batch only when both halves verify, and refuse an old timestamp. The public key (Ed25519 then ML-DSA-65,
base64) is shown under **Checking batches** in the console, and at `GET /v1/security/hooks/key`. Security webhooks use
the same key with `locksmith.security-hook.v1` in place of `locksmith.audit-stream.v1`, so one can never pass as the
other.

The checkpoint lines are signed by the server's audit key, the same checkpoints `locksmith-audit pull` checks. They
prove the records you received were not changed, reordered or dropped, signing key or not.

## When a destination fails

Each destination shows its state in the console: **Sending**, **Failing**, **Paused** or **Off**, with its last
batch and the last error.

- A batch that is refused or does not arrive is tried again after 1, 2, 4, 8 and then 15 minutes, and hourly once the
  destination has failed for an hour.
- After an hour of failures, the log records `audit_stream.failing` and the workspace owners are notified.
- After 7 days the destination is paused (`audit_stream.paused`). **Resume** starts it again from where it stopped,
  so it still gets every record. **Try now** sends at once instead of waiting for the next try.

Every batch that arrives is itself in the log as `audit_stream.sent`. These records ride along with the next batch
and never start one on their own.

If the licence ends or no longer has audit streaming, sending stops and resumes from the same place when it is back.
Unlocking, reading and exporting secrets, and the audit log itself, never stop.
