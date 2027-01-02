---
name: writing-logs
description: How Locksmith code logs and traces with `tracing`: levels, one constant message per event, the shared field names, where to log an error, spans on handlers. Load before adding or changing any `tracing` call (`info!`, `warn!`, `error!`, `debug!`, `trace!`, a span, `#[instrument]`) or any error handling that logs, in a Rust crate or service of this repository.
---

# Writing logs

The Rust services log and trace with `tracing`. `crates/ls-service/src/telemetry/` turns every event and span into OpenTelemetry and exports it over OTLP (Loki for logs, Tempo for traces, Prometheus or Mimir for metrics) when `OTEL_EXPORTER_OTLP_ENDPOINT` is set. Locally, `just up` runs Grafana at http://localhost:3000 and the `grafana` MCP server can query it (`docs/dev-harness.md`).

Anything near a secret, a credential, a header or a request body: load `no-secrets-in-telemetry` too. A failure people must hear about: load `critical-flow-alerts`.

## Levels

| Level | Use it when | Example message | Shipped in the cloud |
| --- | --- | --- | --- |
| critical | A critical flow failed. Only `ls_flows` `fail()` emits it | `critical flow failed` | Yes, and it alerts |
| error | An operation failed and was not recovered; someone should look | `sync run failed` | Yes |
| warn | Something unexpected was handled (retry, fallback, refusal burst, slow dependency) | `provider call retried` | Yes |
| info | A state change or business event worth seeing in a timeline (start, config loaded, secret rotated, plan changed) | `secret rotated` | Yes |
| debug | A decision and the ids behind it, for diagnosing (which branch, which policy matched, cache hit) | `policy matched` | Yes |
| trace | Internals in tight loops | `frame decoded` | No (local only) |

`tracing` has no critical level: critical is an `ERROR` event with `critical = true`, which the telemetry stage maps to OTel `FATAL` with the text `CRITICAL`. Never set `critical` yourself; call `flow.fail(...)` from `ls-flows`.

Expected refusals (a bad token, no grant, a validation error) are `info` or `debug`, not `warn` or `error`: they are the system working. `warn` is for what someone may need to tune; `error` is for what someone must fix.

## One constant message, every variable in a field

The message is a fixed string that names the event, so Loki can group and count it. Everything that varies goes in a named field.

```rust
// Good (services/gateway/src/relay.rs)
tracing::info!(request_id = %request_id, reason, "relay refused by a hold");
tracing::warn!(kind = ?ev.kind, attempt = try_no + 1, "outcome event not appended");

// Bad: the message changes with every request, and nothing is queryable
tracing::info!("relay for {} refused because {}", request_id, reason);
```

`%x` records `Display`, `?x` records `Debug`. Use `?` only on small enums and plain ids. Never on a request, a response, headers, a body, a config, a struct that can hold a secret, or an error type you did not write: `Debug` prints every field. For errors, record `Display` (`error.message = %e`) or, better, a fixed class (see `services/control-plane/src/problem.rs`, whose `db_error_type` names a database error by its SQLSTATE and never its message: `tracing::error!(error.type = %db_error_type(&e), "database error")`).

## Shared field names

Use these names in every new or changed call (OTel names where one exists), so one query finds an id across every service:

| Field | Holds |
| --- | --- |
| `org_id` | Workspace (org) internal UUID |
| `project_id` | Project UUID |
| `secret_id` | Secret UUID (never its name or value) |
| `agent_id` | Agent UUID |
| `user_id` | Person's internal UUID |
| `request_id` | The request's UUID, the one the caller got in `x-request-id` |
| `session_id` | The console's random per-tab `ls.session_id` |
| `http.route` | Route template (`/v1/projects/{project_id}/...`), never the raw path |
| `http.response.status_code` | HTTP status |
| `duration_ms` | Elapsed milliseconds |
| `error.type` | Error class or type name |
| `error.message` | The error's `Display`, never its `Debug` |
| `error.source` | The line of code that made the error (`services/.../relay.rs:120`) |
| `critical_flow` | Critical flow id; set only by `ls-flows` |
| `event.name` | Stable dotted event name when one exists (`critical_flow.failed`) |

`just log-check` (in `just quick` and CI) refuses a dotted id (`org.id`), a name the redaction stage would blank (`keys = 3` prints `[REDACTED]`: say `count`), and a Debug of a request, body or config. Emails, names and IP addresses are never fields (an on-premise admin may turn on personal data for investigations; that is their setting, not a default). Metrics take route templates and status classes as labels, never ids.

## One closing line per request

Every service ends a request with one `request finished` event (`telemetry::request_finished`): route, status, `duration_ms`, `request_id`, and, when it was refused or failed, `error.type`, `error.message` and `error.source`. Do not add a second line that says the same.

- **API:** return an `ApiError`; its constructor remembers the calling line. A literal message is logged (`ApiError::validation("the name is too long")`); one built with `format!` can quote the caller, so only its type and line are.
- **Gateway:** `relay::error` and `error_with` do the same.
- **Your own error response:** `telemetry::Refusal { .. }.note(&mut response)`.

A call to another service that fails is logged by the client that made it: `telemetry::call_unanswered(peer, call, ls_http::error_type(&e))` when no answer came, `telemetry::call_refused(peer, call, status)` when the answer was an unexpected status.

A background job that fails names the workspace and the class of the error. `"the job failed"` alone tells the reader nothing: write `tracing::error!(org_id = %org, error.type = %db_error_type(&e), "sync run failed")`.

`locksmithd` and `smith` are not services: the daemon writes plain lines through `crates/locksmithd/src/log.rs`, and `LOCKSMITH_LOG=debug` turns on more in both.

## Log an error once, where it is handled

Propagate with `?` and let the layer that decides what happens (answers the request, retries, gives up) log it once, with the ids it has. Logging at every `?` repeats the same failure five times with less context each time.

```rust
// services/gateway/src/relay/run.rs: every check in `run` returns a `Failure` through `?` without
// logging; `handle_scoped` records the outcome on the relay span and logs once.
span.record("outcome", outcome.as_str());
// ...
Err(f) if f.is_refusal() => {
    tracing::info!(reason = f.slug, "relay refused");
    error(f.status, f.slug, &request_id)
}
```

A failure that must reach a person is a critical flow, not a louder log line: load `critical-flow-alerts`.

## Spans

- Put a span on each request handler and each background unit of work: `#[instrument(skip_all, fields(org_id = %org.org_id))]`. `skip_all` is required: without it `instrument` records every argument with `Debug`, which can print a secret or a whole request.
- For a span opened by hand, declare late fields as `tracing::field::Empty` and record them when known, as the relay does (`outcome`, `upstream.status` in `services/gateway/src/relay.rs`).
- In async code instrument the future (`.instrument(span)`); never hold `span.enter()` across an `.await`.

## Check your change

1. `just up`, run the service (`just api`), exercise the path.
2. In Grafana Explore (Loki): `{service_name="locksmith-api"} |= "your message"`; confirm the fields, the level and that no value, header or body appears.
3. `just quick` before pushing.
