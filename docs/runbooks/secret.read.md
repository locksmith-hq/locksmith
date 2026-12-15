# secret.read: Read a secret

Priority **P1**. Alerts on: any single failure.

## What it is

The gateway opens a stored secret version: it fetches the envelope from the control plane, unwraps the data key with its KMS credential and opens the ciphertext (`Decryptor::decrypt` in `services/gateway/src/decrypt.rs`). Relay, Git delegation and sync all read through it.

**Impact when it fails:** Agents can't use the secret: relays and Git operations that need it fail.

A missing version (`NotFound`) is a refusal, not a failure.

## Find the failure

In Grafana (Explore, Loki), the failure event holds the error, its cause chain (`error_cause_chain`) and the stack trace (`exception_stacktrace`):

```logql
{service_name=~".+"} | critical_flow="secret.read"
```

Open its trace from the event's `trace_id` to see every span of the request. The counter shows how runs end:

```promql
sum by (outcome) (increase(locksmith_critical_flow_total{flow="secret.read"}[15m]))
```

Outcomes: `ok`, `refused` (an expected refusal, never alerted on), `failure`, `abandoned` (a panic before the run ended: a failure), `cancelled` (dropped without an end, usually a client that went away: counted, never alerted on).

## Check

1. `error.message` names the step: `secret material unavailable` (the control plane's internal material endpoint), `data key unwrap failed` (the KMS: OpenBao transit or AWS KMS), or `secret version did not decrypt` (the ciphertext or its binding).
2. Material: check the control plane is up and the gateway's service token is accepted (`Denied` in the message means the token was refused).
3. Unwrap: check the KMS is reachable and the gateway's KMS credential is valid and not expired.
4. Did not decrypt: the stored envelope does not open under its binding. Do not retry blindly; collect the secret id and version from the event and escalate, since this can mean corrupted or tampered data.

## Close

When it is fixed, note the cause and the fix in the alert's incident. If the failure exposed a secret in a log, follow the leak runbook in `.claude/skills/no-secrets-in-telemetry/SKILL.md` first: rotate, then delete the lines, then fix.
