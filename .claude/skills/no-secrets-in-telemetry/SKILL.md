---
name: no-secrets-in-telemetry
description: Keeps secret values, credentials and personal data out of logs, spans, metrics and Sentry, and says what to do if one leaks (rotate, delete the lines, fix). Load before touching secrets, keys, tokens, credentials, auth, headers, request or response bodies, Sentry or session replay, or any log call near them, and whenever a secret may have reached a log.
---

# No secrets in telemetry

A secret in a log is the worst failure this system can have: everyone who can read logs can read it, usually a wider group than those allowed to read that secret. Six layers stop it, and a canary test proves they work. This skill is the last layer, not the first: if your code needs it to be safe, fix the code.

Load `writing-logs` for levels and field names.

## The six layers, and why each exists

1. **Types.** Secret values live only in `secrecy` / `zeroize` types with no `Debug`, `Display`, `Serialize` or `Clone` (AGENTS.md security rules): `SecretString`, `ls_envelope::SecretBytes`, `SecretKey32`. A value that cannot be formatted cannot be logged by accident. A compile-time assertion fails the build if one gains those traits.
2. **The log-call lint** (`scripts/log-check.py`, `just log-check`). Refuses `tracing` fields whose names are on the deny list below and `?` (Debug) formatting of request, response, header and body types. Runs in `just quick` and CI. It catches the careless call; it cannot see a secret inside an innocently named field.
3. **The redaction stage** (`crates/ls-service/src/telemetry/`). Every event and span passes it before any sink (stdout, file, ring buffer, OTLP). It replaces deny-listed field values with `[REDACTED]` and scans every string for secret shapes: bearer and basic auth headers, JWTs, PEM blocks, cloud and Git provider key formats, Locksmith's own token prefixes, URL userinfo and query tokens. It catches known shapes; a random API key has none.
4. **Value matching where we hold the value.** Code that holds a decrypted secret (relay, sync, MCP gateway) registers it with an `ls-redact` `Redactor`, which also matches its base64, hex, URL and other encodings for as long as the request runs. This is the only layer that catches a shapeless value.
5. **The collector** (cloud). The OpenTelemetry collector's redaction processor runs the same patterns again before data leaves AWS.
6. **Sentry** (console and website). `sendDefaultPii: false`, no request bodies or input values, Session Replay with Sentry's masking on and secret fields blocked (`data-sentry-block`), URLs stripped of query strings and fragments (share links carry tokens), `beforeSend` and `beforeBreadcrumb` running the same patterns.

## Deny-listed field names

A field whose name contains any of these is refused by the lint and redacted by the stage, whatever it holds:

`password`, `secret`, `token`, `key`, `authorization`, `cookie`, `plaintext`, `value`, `dsn`, `private`, `seed`, `otp`

Name ids for what they are: `secret_id`, not `secret`. An id whose natural name contains a deny-listed word (a KMS `kms_key_id`) is kept when it ends in `_id`, `_ids` or `.id`; prefer the shared names from `writing-logs`.

## What may be logged

| Safe | Never |
| --- | --- |
| Internal UUIDs and public ids (`org_id`, `secret_id`, `agent_id`, `user_id`) | Secret values, data keys, seal private keys, passphrases, recovery phrases |
| Counts, sizes, durations, versions | Tokens of any kind (agent, bearer, OIDC, share-link, short-lived credentials, one-time codes) |
| Route templates (`http.route`), status codes and classes | Headers, cookies, request and response bodies |
| Fixed reasons and slugs (`no_grant`, `decrypt_failed`) | URLs with a query string or fragment, raw paths with ids of other orgs |
| Error classes and `Display` of our own error types | `Debug` of any error or struct you did not write; database error messages (they can echo parameters) |
| Upstream host (after the binding check) | Emails, names, IP addresses (on-premise admins may opt in; never a default) |

Real examples:

```rust
// services/gateway/src/decrypt.rs: no type that holds a key or a value implements Debug, Display
// or Clone, and no error carries key material, the value or a KMS / control-plane response body.

// services/control-plane/src/problem.rs: a database error is logged by its SQLSTATE code only
tracing::error!(error.type = %db_error_type(&e), "database error");

// services/gateway/src/relay.rs: the relay span names the secret by id and the upstream by host
tracing::info_span!("relay", request_id = %request_id, agent_id = %agent.agent_id,
    secret_id = %req.secret_id, upstream.host = %host, /* ... */);
```

## Registering a value you hold with `ls-redact`

When your code decrypts or receives a secret value, build a `Redactor` with it before anything that value touches can be logged or returned, and pass output through it. The relay does this for every upstream response (`services/gateway/src/relay.rs`):

```rust
use ls_redact::{MIN_ENCODED_LEN, Redactor, Secret};

// Values shorter than MIN_ENCODED_LEN cannot be matched in every encoding: refuse (fail closed).
let mut secrets = vec![Secret::new(REDACTION_LABEL, &key)];
let redactor = Redactor::new(&secrets);
let body = redactor.redact_all(&raw);                   // every encoding ls-redact knows
let leaked = !redactor.find(&body).is_empty();          // still there: withhold the response
```

Never log the value to "check" it, not even at trace level or in a test: debug and trace pass the same stage, and test output lands in CI logs.

## Extending the scanner and the canary test

- **A new secret shape** (a provider's key prefix, a new Locksmith token prefix): add its pattern to the redaction stage's scanner with a test that a sample is replaced, and add the same pattern to the collector's redaction processor (locksmith-cloud) and the console's Sentry `beforeSend`.
- **A new sink or export path** (a file, an export API, a bundle): add it to the canary test, which plants a random canary secret, drives the main flows with every level on, and fails if the canary appears in any sink in any encoding `ls-redact` knows.
- **A new field that can hold user input**: give it a name that says what it is and keep it off the deny list only if it can never carry a credential.

## If a secret leaks anyway

Act in this order. The order matters: deleting the log first leaves a live credential with whoever already read it.

1. **Rotate the secret first.** Revoke or rotate it at its provider and save the new value in Locksmith (a new version). If it was a Locksmith credential (an agent token, a share link, a short-lived credential), revoke it in the console. Assume it was read.
2. **Delete the lines.** Find every copy with the narrowest query and time range that covers them:
   - Grafana Cloud Loki: a delete request by query and time range (`POST /loki/api/v1/delete` with `query={service_name="..."} |= "<distinctive part of the line, not the secret>"`, `start`, `end`), then confirm the lines are gone once it is processed.
   - Tempo has no delete by query: if the value was in a span attribute, note the trace ids and the retention date, and ask Grafana support to purge them.
   - Sentry: delete the event (and the issue if every event carries it) and its replay.
   - Locally (`just up`): recreate the `lgtm` container; its data is not kept.
   - On-premise: the organization owns its logs; tell its admins which sinks and time range to purge.
3. **Fix the cause.** Change the call (a secrecy type, a fixed reason in place of the value, `skip_all` on `#[instrument]`), add the leaked shape to the scanner, and add the path to the canary test so CI catches it next time.
4. Record what leaked (kind, never the value), where, for how long and who could read it.
