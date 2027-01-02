//! What the agent hears when a call is refused or waits.

use super::*;

/// A refused call. The message is the code and then its `detail`: many clients show the agent the message alone, and
/// a bare code does not say who decides or what to do next.
pub(super) fn refusal(code: &'static str, data: serde_json::Value) -> McpError {
    let message = match data["detail"].as_str() {
        Some(detail) => format!("{code}: {detail}"),
        None => code.to_owned(),
    };
    McpError::invalid_request(message, Some(data))
}

/// A `hold` (`approve`) call: a final deny. The code stays `approval_required`; `data` says the
/// call was refused, not queued, because no approver is available to this gateway.
pub(super) fn approval_unavailable() -> McpError {
    refusal(
        "approval_required",
        serde_json::json!({
            "denied": true,
            "reason": "approval_unavailable",
            "detail": "This tool call needs an approval and no approver is available, so it was denied.",
        }),
    )
}

/// A held call that waits for a person: refused now (an MCP client would give up long before a person answers), with
/// what to tell the person and the request to point them to.
pub(super) fn approval_pending(request: Option<String>) -> McpError {
    refusal(
        "approval_required",
        serde_json::json!({
            "denied": true,
            "reason": "approval_pending",
            "detail": match &request {
                Some(id) => format!(
                    "This tool needs a person's approval, so the call was not run. Locksmith asked the people who can \
                     approve it (request {id}, in Smith MCP > Requests). Call the tool again with the same arguments \
                     once it is approved."
                ),
                None => "This tool needs a person's approval, so the call was not run. Locksmith asked the people \
                         who can approve it. Call the tool again with the same arguments once it is approved."
                    .to_owned(),
            },
            "request_id": request,
        }),
    )
}

/// A held call a person denied a short while ago.
pub(super) fn approval_denied(request: Option<String>) -> McpError {
    refusal(
        "approval_required",
        serde_json::json!({
            "denied": true,
            "reason": "approval_denied",
            "detail": "A person denied this call, so it was not run. Do not try it again unless they ask you to; \
                       the request says why if they left a note.",
            "request_id": request,
        }),
    )
}

/// A held call nobody can approve for this agent, or one more than it may have waiting.
pub(super) fn approval_refused(detail: &'static str) -> McpError {
    refusal(
        "approval_required",
        serde_json::json!({
            "denied": true,
            "reason": "approval_unavailable",
            "detail": detail,
        }),
    )
}

/// A `deny` call, with words the agent can pass on.
pub(super) fn tool_denied() -> McpError {
    refusal(
        "tool_denied",
        serde_json::json!({
            "denied": true,
            "reason": "denied",
            "detail": "A Locksmith access rule denies this tool to this agent, so the call was not run. An owner, \
                       an admin or the server's stewards can change it in Smith MCP > Access rules.",
        }),
    )
}

/// SHA-256 of a call's arguments as JSON text, lowercase hex: how a person's approval of one call is matched to the
/// agent's next try.
pub(super) fn args_sha256(args: Option<&serde_json::Map<String, serde_json::Value>>) -> String {
    use sha2::{Digest, Sha256};
    let text = match args {
        Some(a) => serde_json::to_vec(a).unwrap_or_default(),
        None => b"{}".to_vec(),
    };
    let digest: [u8; 32] = Sha256::digest(text).into();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// The one error for a name outside the catalogue and for a `hide` tool.
pub(super) fn unknown_tool() -> McpError {
    McpError::invalid_params("unknown_tool", None)
}

/// An elicitation refusal as the agent sees it: the fixed slug and words it can pass on.
pub(super) fn input_error(e: elicit::ElicitError) -> McpError {
    McpError::invalid_request(
        e.slug(),
        Some(serde_json::json!({ "reason": e.slug(), "detail": e.detail() })),
    )
}

/// The slug the control plane takes for a hop error that says the server cannot be used, else `None`: the
/// connection failed or timed out, the server answered HTTP 499 or above, or it refused the credential Locksmith holds
/// for it (its own sign-in ended at its vendor). A tool's own error, a blocked address, a missing or unusable secret, a
/// redaction and the gateway's own faults do not count: the server answered, or the fault is not the server's.
pub(crate) fn link_failure(e: hop::HopError) -> Option<&'static str> {
    use hop::HopError;
    match e {
        HopError::Unreachable | HopError::Timeout | HopError::Unavailable => Some(e.slug()),
        // The server refused the credential Locksmith holds for it: its own sign-in ended at its vendor. Counted the
        // same way, so owners and admins are told when it keeps happening.
        HopError::Unauthorized | HopError::Forbidden | HopError::OauthRequired => Some(e.slug()),
        HopError::Denied
        // One user's sign-in: the server works for the others.
        | HopError::SignInNeeded
        | HopError::SignInUnavailable
        | HopError::DeniedAddress
        | HopError::SecretUnavailable
        | HopError::SecretUnusable
        | HopError::SecretTooShort
        | HopError::Upstream
        | HopError::Unsupported
        | HopError::SecretInAnswer
        | HopError::SecretInSkill
        | HopError::RedactionFailed
        | HopError::Internal => None,
    }
}
