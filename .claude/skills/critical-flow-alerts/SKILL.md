---
name: critical-flow-alerts
description: Declares a critical flow with `ls-flows` so its failures page a person with the full error, and says where its Grafana alert rule and runbook are made. Load when building or changing a user-critical feature (reading, unlocking, exporting or writing secrets, the gateway relay, the audit ledger, sign-in, MCP, KMS), when someone asks for an alert on a failure, or when changing `crates/ls-flows` or `infra/observability`.
---

# Critical-flow alerts

A critical flow is declared once in Rust and that one declaration gives it a span tag, a failure event and a counter. The crate is `crates/ls-flows`; the free core's flows are in `crates/ls-flows/src/catalog.rs`. Its Grafana alert rule and its runbook are in the private `locksmith-cloud` repository (`infra/observability/rules`, `docs/runbooks`), generated and written there from the declaration here.

## When a flow deserves to be critical

Make it critical when its failure means a person must act now or soon:

- customers can't reach their secrets, agents can't work, or audit integrity is at risk (P1);
- an important or paid flow is broken but secrets still work (P2);
- something is degraded or partial (P3), or only worth knowing (P4).

Not critical: an expected refusal (bad input, no permission, not found), a failure the code retries and recovers from, anything already covered by a broader flow on the same path. Unlock, export, read and write must never depend on licensing or billing; never make a plan check part of their flow.

## Priority and trigger

| Priority | Delivery | Repeat |
| --- | --- | --- |
| P1 | Phone push (overrides silent mode), email, hub, 24/7 | Every 15 min until acknowledged |
| P2 | Phone push and email | Every hour |
| P3 | Email and hub | Daily digest |
| P4 | Hub only | Weekly digest |

| Trigger | Fires when | Suits |
| --- | --- | --- |
| `Trigger::EveryFailure` | Any single failure (Loki rule on the failure event) | Flows that should never fail: secret read, audit append |
| `Trigger::Ratio { above, window_secs, or_at_least }` | Failed share of runs over the window (PromQL on the counter), or a fixed number of failures in its own window (Loki rule on the failure events, so it also works with little traffic; an `error.type` starting with `upstream_`, a target that is down, is not counted) | Flows with expected noise: relay, sign-in, MCP tool calls, the audit checkpoint pass |
| `Trigger::Absent { window_secs }` | No `ok` run in the window while the service reports any flow | Webhooks and jobs that must run at least once a window |
| `Trigger::SentryIssue` | Sentry alerts on the console's issue; no Grafana rule | Browser-only flows: `console.secret_reveal`, `secret.unlock`, `secret.export` |

## Declare it

In `crates/ls-flows/src/catalog.rs` (paid flows: in the private build's own crate, same macro):

```rust
pub static SECRET_READ: CriticalFlow = CriticalFlow {
    id: "secret.read",                       // dotted lower case, stable: it is a label
    name: "Read a secret",
    priority: Priority::P1,
    trigger: Trigger::EveryFailure,
    runbook: "docs/runbooks/secret.read.md", // always docs/runbooks/<id>.md, in locksmith-cloud
};
register!(SECRET_READ);
```

`cargo test -p ls-flows` fails while an id repeats or while a flow with a Grafana rule has no `<FLOW>.start()` call site in `services/` or `crates/` (a rule nothing can trigger). Name the static for the id (`secret.read` is `SECRET_READ`).

The alert rule and the runbook come after the merge, in `locksmith-cloud`: the pull request that moves its pin of this repository past your change regenerates the rules and adds `docs/runbooks/<id>.md`, and its tests fail until both are there. Its `cloud-observability` skill has the command. Put no alert rule and no runbook in this repository. Say in your pull request what the flow is, the impact when it fails and what to check, so the runbook can be written from it.

## Use it at the call site

`start()` opens a span tagged `critical_flow` and `flow.priority`. End every run exactly once:

- `flow.ok()`: it worked.
- `flow.refused("slug")`: an expected refusal (counted, never alerted).
- `flow.fail(err)` / `flow.fail_ref(&err)`: emits one critical event with `error.type`, `error.message` (`Display` only), the cause chain and a backtrace captured there, then returns the error unchanged. For something that is not an `Error` (a status, an outcome slug) use `flow.fail_with("type", &"fixed message")`. Never put caller input or a value in the message.

A guard dropped while its thread panics counts as `abandoned`, a failure, so a panic still alerts. A guard dropped any other way without an end counts as `cancelled` (usually a client that went away) and never alerts, so end every early return with `fail`: `.map_err(|e| flow.fail(e))?`. A run that found nothing to do (a scheduled pass with no work due) ends with `flow.skip()` and is not counted; a job that retries every few seconds sends one critical event and then `flow.fail_repeated(..)` (counted, logged as a warning) until a quiet period has passed.

```rust
// services/gateway/src/decrypt.rs
let flow = ls_flows::catalog::SECRET_READ.start();
let result = self.open(secret_id, version).instrument(flow.span().clone()).await;
match &result {
    Ok(_) => flow.ok(),
    Err(DecryptError::Material(MaterialError::NotFound)) => flow.refused("not_found"),
    Err(e) => flow.fail_ref(e),
}
```

The short form for synchronous code: `let v = flow.in_scope(read).map_err(|e| flow.fail(e))?; flow.ok();`. In the control plane, `crate::flows::end_api(flow, &result)` ends a run from an `ApiError` result (5xx a failure, 4xx a refusal) and `crate::flows::fail_sql` fails one with a database error's class and SQLSTATE code only. In async code always instrument with `flow.span()`; never hold `span.enter()` across an `.await`. A handler future dropped because the client went away counts as `cancelled`, not a failure.

Never set `critical = true` or `critical_flow` on an event yourself; only `ls-flows` does.

## Tag console errors for Sentry

Run a browser flow's code inside `withFlow("<flow id>", fn)` from `@locksmith/browser-telemetry` and report what it throws with `reportError`; the Sentry event then carries `critical_flow`. The id is a plain string: copy it from the catalog. Never put a value in a tag, extra or breadcrumb (load `no-secrets-in-telemetry`).

## Check it locally

1. `just up`: the `lgtm` Grafana (http://localhost:3000) provisions the Critical flows dashboard.
2. Run the service with OTLP on (`just api`) and force a failure: stop the dependency (`docker compose -f infra/compose/compose.yaml stop openbao` breaks unwrap for secret.read), or return an error from the call in a scratch change.
3. In Explore (Loki): `{service_name=~".+"} | critical_flow="<id>"` shows the event with `error_message`, `error_cause_chain` and `exception_stacktrace`. The counter: `sum by (outcome) (increase(locksmith_critical_flow_total{flow="<id>"}[15m]))`.
4. Revert any scratch change.

`locksmith-cloud` applies the rules to Grafana Cloud through OpenTofu and routes them by the `priority` label.
