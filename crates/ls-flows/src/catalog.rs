//! The free core's critical flows (design: "First flows to declare").
//!
//! They live here, not next to their call sites, so the rule generator (`flow-rules`) sees every
//! one of them without linking the services: the generated rules file is complete by
//! construction. A call site imports its flow from here (`ls_flows::catalog::SECRET_READ`).
//! Paid flows are declared the same way in the private build's own crates and registered with
//! [`crate::register!`]; that build runs its own generator over [`crate::all`].
//!
//! Adding a flow: declare it below as the `static` named for its id (`secret.read` is
//! `SECRET_READ`), register it, write `docs/runbooks/<id>.md`, call it at its call site, then run
//! `cargo run -p ls-flows --bin flow-rules`. A flow a service alerts on needs a call site
//! (`SECRET_READ.start()`) in the services or crates, or its rule could never fire; the
//! `call_sites` test checks it. A flow that runs only in the browser is a
//! [`Trigger::SentryIssue`].

use crate::{CriticalFlow, Failures, Priority, Trigger, register};

const MIN: u64 = 60;

/// The gateway opens a stored secret version (relay, Git delegation, sync).
pub static SECRET_READ: CriticalFlow = CriticalFlow {
    id: "secret.read",
    name: "Read a secret",
    priority: Priority::P1,
    trigger: Trigger::EveryFailure,
    runbook: "docs/runbooks/secret.read.md",
};
register!(SECRET_READ);

/// A person unlocks their secrets. Unlocking happens in the browser and the CLI, not in a
/// service, so no service can log its failure: the console reports it to Sentry.
pub static SECRET_UNLOCK: CriticalFlow = CriticalFlow {
    id: "secret.unlock",
    name: "Unlock secrets",
    priority: Priority::P1,
    trigger: Trigger::SentryIssue,
    runbook: "docs/runbooks/secret.unlock.md",
};
register!(SECRET_UNLOCK);

/// A person exports their secrets. Like unlocking, it runs in the browser: the console reports
/// it to Sentry.
pub static SECRET_EXPORT: CriticalFlow = CriticalFlow {
    id: "secret.export",
    name: "Export secrets",
    priority: Priority::P1,
    trigger: Trigger::SentryIssue,
    runbook: "docs/runbooks/secret.export.md",
};
register!(SECRET_EXPORT);

/// An agent's request through the gateway relay. The count, like the ones of the other shares
/// below, fits an install with little traffic; a busy one reaches it with a share too small to
/// matter, so raise it (never the share) when that happens.
pub static GATEWAY_RELAY: CriticalFlow = CriticalFlow {
    id: "gateway.relay",
    name: "Relay an agent request",
    priority: Priority::P1,
    trigger: Trigger::Ratio {
        above: 0.05,
        window_secs: 5 * MIN,
        or_at_least: Failures {
            count: 5,
            window_secs: 30 * MIN,
        },
    },
    runbook: "docs/runbooks/gateway.relay.md",
};
register!(GATEWAY_RELAY);

/// An event appended to an org's audit ledger.
pub static AUDIT_APPEND: CriticalFlow = CriticalFlow {
    id: "audit.append",
    name: "Append to the audit ledger",
    priority: Priority::P1,
    trigger: Trigger::EveryFailure,
    runbook: "docs/runbooks/audit.append.md",
};
register!(AUDIT_APPEND);

/// The scheduled pass that signs audit checkpoints. Passes with nothing due are not counted, so
/// the ratio is over passes that signed or tried to: one org that keeps failing raises it at
/// once, a single failed pass followed by a good one does not. A process whose passes keep failing
/// sends an event every 10 minutes, so three in half an hour are one process failing for that long,
/// or several failing together.
pub static AUDIT_CHECKPOINT: CriticalFlow = CriticalFlow {
    id: "audit.checkpoint",
    name: "Sign audit checkpoints",
    priority: Priority::P1,
    trigger: Trigger::Ratio {
        above: 0.5,
        window_secs: 15 * MIN,
        or_at_least: Failures {
            count: 3,
            window_secs: 30 * MIN,
        },
    },
    runbook: "docs/runbooks/audit.checkpoint.md",
};
register!(AUDIT_CHECKPOINT);

/// A person signs in: the console's sign-in marker (`POST /v1/auth/sign-in`), which verifies
/// the person's token with the issuer and records the sign-in in the audit ledger.
/// With cookie sign-in, also the callback (`GET /v1/auth/callback`) that exchanges the issuer's
/// code and starts the session.
///
/// While a database that pauses when idle starts, the console asks again for up to 90 seconds: a
/// slow start is at most a few failures in one minute, so the count is above that.
pub static AUTH_SIGN_IN: CriticalFlow = CriticalFlow {
    id: "auth.sign_in",
    name: "Sign in",
    priority: Priority::P1,
    trigger: Trigger::Ratio {
        above: 0.20,
        window_secs: 10 * MIN,
        or_at_least: Failures {
            count: 5,
            window_secs: 30 * MIN,
        },
    },
    runbook: "docs/runbooks/auth.sign_in.md",
};
register!(AUTH_SIGN_IN);

/// A new secret version is saved.
pub static SECRET_WRITE: CriticalFlow = CriticalFlow {
    id: "secret.write",
    name: "Save a secret version",
    priority: Priority::P2,
    trigger: Trigger::EveryFailure,
    runbook: "docs/runbooks/secret.write.md",
};
register!(SECRET_WRITE);

/// An agent calls a tool of the gateway's MCP server.
pub static MCP_TOOL_CALL: CriticalFlow = CriticalFlow {
    id: "mcp.tool_call",
    name: "Call an MCP tool",
    priority: Priority::P2,
    trigger: Trigger::Ratio {
        above: 0.10,
        window_secs: 10 * MIN,
        or_at_least: Failures {
            count: 5,
            window_secs: 30 * MIN,
        },
    },
    runbook: "docs/runbooks/mcp.tool_call.md",
};
register!(MCP_TOOL_CALL);

/// An agent uses a Locksmith KMS key through the gateway.
pub static KMS_OPERATION: CriticalFlow = CriticalFlow {
    id: "kms.operation",
    name: "Use a KMS key",
    priority: Priority::P2,
    trigger: Trigger::EveryFailure,
    runbook: "docs/runbooks/kms.operation.md",
};
register!(KMS_OPERATION);

/// The console decrypts a secret in the browser to show it. Reported to Sentry by the console.
pub static CONSOLE_SECRET_REVEAL: CriticalFlow = CriticalFlow {
    id: "console.secret_reveal",
    name: "Reveal a secret in the console",
    priority: Priority::P1,
    trigger: Trigger::SentryIssue,
    runbook: "docs/runbooks/console.secret_reveal.md",
};
register!(CONSOLE_SECRET_REVEAL);
