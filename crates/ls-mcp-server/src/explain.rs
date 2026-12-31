//! `explain_block` for both MCP layers (m1-remote-mcp task 2.2, lead ruling on rescue #519).
//!
//! A static table from a refusal code to a plain explanation and next step. The caller passes the
//! reason it already received, so no block history is stored. No I/O and no secret material; the
//! caller's text is never echoed back (it can hold anything the caller pasted).

use serde_json::{Value, json};

/// What a refusal code means and what the caller does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Explanation {
    /// The matched code, or `None` when nothing known matched.
    pub rule: Option<&'static str>,
    pub explanation: &'static str,
    pub next_step: &'static str,
}

const ASK_HUMAN: &str = "Ask the human who manages this agent.";

/// Rows are tried in order and the first code found in the normalized reason wins, so a code that
/// contains another (`denied_address` and `denied`, `short_lived_unknown_or_expired` and
/// `expired`) comes first. Codes are the ones the gateway relay, the MCP layer and
/// `locksmith-mcp` really emit.
const TABLE: &[(&str, &str, &str)] = &[
    (
        "short_lived_unknown_or_expired",
        "That short-lived credential does not exist or has expired.",
        "Issue a new short-lived credential and use it before it expires.",
    ),
    (
        "short_lived_unavailable",
        "This gateway cannot issue short-lived credentials: it runs as several instances and has no store they share.",
        "Use the relay with your own agent token instead, or ask the human.",
    ),
    (
        "approval_unavailable",
        "This call needs a person's approval, and nobody can be asked for it right now, so it was not run.",
        "Do not retry or look for a workaround; tell the human that this agent has no approver.",
    ),
    (
        "approval_denied",
        "A person looked at this call and denied it, so it was not run.",
        "Do not retry or look for a workaround; ask the human what to do instead.",
    ),
    (
        "approvals_busy",
        "This call needs a person's approval, and this agent already has too many calls waiting for one.",
        "Tell the human that approvals are waiting in the Locksmith console, and send the call again once some are decided.",
    ),
    (
        "approval_required",
        "This call needs a person's approval first, so it was not run.",
        "Tell the human that it waits for approval in the Locksmith console, with the link if there is one. If the refusal has an approval_id, check_approval says when they decided; if it has a reason and a detail instead, follow those: approval_denied and approval_unavailable are final. Once a person approves the call, send exactly the same call again. Do not change it or look for a workaround.",
    ),
    (
        "push_unreadable",
        "This agent's pushes need a person's approval, and what this push changes could not be read, so it was not sent.",
        "Push again without signing the push (git push --no-signed). Do not look for a workaround.",
    ),
    (
        "role_refused",
        "AWS did not let the gateway use the role this secret stands for.",
        "Tell the human to check that the role exists, trusts Locksmith and requires the external ID the console shows for it.",
    ),
    (
        "aws_identity_missing",
        "This gateway has no AWS identity, so it cannot use a role that stores no key.",
        "Tell the human who runs the gateway to give it one, or to bind an AWS access key instead.",
    ),
    (
        "gcp_refused",
        "Google Cloud did not let the gateway in with the cloud role this secret stands for.",
        "Tell the human to check that the workload identity provider trusts the issuer the console shows, and that the subject may use the service account.",
    ),
    (
        "gcp_identity_missing",
        "This gateway signs no identity tokens, so it cannot reach Google Cloud without a stored key.",
        "Tell the human who runs the gateway to give it an issuer key.",
    ),
    (
        "gcp_unreachable",
        "The gateway could not reach Google Cloud to sign in.",
        "Try again in a moment; if it keeps failing, tell the human.",
    ),
    (
        "host_key_mismatch",
        "The SSH server did not prove it has the host key saved for it, so the login was not signed.",
        "Do not retry or turn host key checks off. Tell the human: the server was replaced, or something else answers at its address.",
    ),
    (
        "user_not_allowed",
        "The key logs in as one user on that SSH server, and the login names another.",
        "Log in as the user `smith ssh list` shows for the server.",
    ),
    (
        "not_a_login",
        "Only a login to the saved SSH server is signed with that key, and this was not one.",
        "Use `smith ssh` to log in; the key signs no files, commits or forwarded connections.",
    ),
    (
        "ssh_key_unusable",
        "The saved SSH key could not be used: it has no value, or it is not the private half of the public key saved with the server.",
        "Tell the human to add the server again with a new key.",
    ),
    (
        "sts_unreachable",
        "The gateway could not reach AWS to start a session.",
        "Try again in a moment; if it keeps failing, tell the human.",
    ),
    (
        "aws_key_refused",
        "AWS refused to start a session with the stored key and its role.",
        "Tell the human to check the AWS key and the role in the binding.",
    ),
    (
        "sts_error",
        "AWS did not start a session, and its answer was not a plain refusal.",
        "Try once more; if it keeps failing, tell the human to check the role and the external ID in the binding.",
    ),
    (
        "access_ends_soon",
        "This agent's access to the cloud role ends in less than 15 minutes, and the cloud gives out no credentials that short, so none were given.",
        "Tell the human that the access is about to end. If you still need it, ask for more time.",
    ),
    (
        "not_asked",
        "The request for access was not taken; its message says why.",
        "Do what the message says. Do not ask again with other words.",
    ),
    (
        "limit_denied",
        "The limits set for this agent do not allow that method, host or path.",
        "Do not retry; ask the human to change the agent's limits if the call is needed.",
    ),
    (
        "rate_limited",
        "This agent has used up the number of calls its limits allow for now.",
        "Wait a while and send the call again.",
    ),
    (
        "agents_paused",
        "An admin paused all agents in this workspace.",
        "Stop and tell the human. Calls work again when an admin resumes agents; no need to sign in again.",
    ),
    (
        "binding_required",
        "This key is in production and has no binding, so there is nowhere it may be sent yet.",
        "Do not retry. Ask a workspace owner or admin to bind the key to its host on the Bindings page of the Locksmith console.",
    ),
    (
        "binding_unavailable",
        "The key could not be bound to that host right now, so nothing was sent.",
        "Retry later. If it keeps happening, tell the human.",
    ),
    (
        "denied_address",
        "The destination resolves to an address the relay never contacts (private, loopback or link-local).",
        "Use a public https host. Do not look for a way around the address rule; ask the human if the host is legitimate.",
    ),
    (
        "allowed_origin",
        "The request origin is not the one allowed for that credential.",
        "Send the request to the origin the credential was issued for, or issue a new credential.",
    ),
    (
        "grants_unavailable",
        "The grants service could not be read, so the request was refused to be safe.",
        "Retry later. If it keeps happening, tell the human.",
    ),
    (
        "secret_unavailable",
        "The key is not available right now.",
        "Retry later, or ask the human to check the key.",
    ),
    (
        "secret_too_short",
        "The key's value is shorter than 8 characters, too short for the gateway to keep out of answers, so nothing was sent.",
        "Do not retry. Ask the human to store the key's full value as a new version.",
    ),
    (
        "secret_unusable",
        "The key exists but cannot be used for this request.",
        "Do not retry with other values; ask the human to check the key.",
    ),
    (
        "audit_unavailable",
        "The request was not sent because it could not be recorded in the audit log.",
        "Retry later. If it keeps happening, tell the human.",
    ),
    (
        "response_withheld",
        "The upstream response was withheld because it could not be made safe to return.",
        "Do not retry in a loop; ask the human to review the request.",
    ),
    (
        "upstream_timeout",
        "The upstream service did not answer in time.",
        "Retry later with a smaller request.",
    ),
    (
        "upstream_unreachable",
        "The upstream service could not be reached.",
        "Check the url and retry later.",
    ),
    (
        "audit_failed",
        "The request could not be recorded in the audit log, so it was not completed.",
        "Retry later. If it keeps happening, tell the human.",
    ),
    (
        "unknown_database",
        "No database has that name for this agent, or its access has ended.",
        "Use the database that list_my_keys gives; otherwise ask the human.",
    ),
    (
        "sign_in_refused",
        "The database refused the user or password saved in Locksmith.",
        "Do not retry. Ask the human to check them.",
    ),
    (
        "superuser_refused",
        "The saved database user is a superuser, and agents do not query with one.",
        "Do not retry. Ask the human to save a user with only the rights this agent needs.",
    ),
    (
        "query_failed",
        "The database refused the statement; its own error says why.",
        "Fix the statement and send it again.",
    ),
    (
        "query_timeout",
        "The statement ran for more than 30 seconds and was stopped. Nothing was saved.",
        "Narrow it down, or ask the human to run it.",
    ),
    (
        "copy_refused",
        "COPY to or from the client is not possible through the gateway.",
        "Use SELECT or INSERT.",
    ),
    (
        "too_many_queries",
        "Too many database queries of the workspace are running.",
        "Send it again when others have ended.",
    ),
    (
        "access_ended",
        "The agent's access to the database ended while the statement ran.",
        "Stop and tell the human.",
    ),
    (
        "connection_lost",
        "The connection to the database broke before the end. Nothing was saved.",
        "Retry later. If it keeps happening, tell the human.",
    ),
    (
        "outcome_unknown",
        "The connection broke while the changes were being saved, so they may or may not be there.",
        "Read the data before you send the change again.",
    ),
    (
        "upstream_error",
        "The upstream service answered with an error.",
        "Check the request and retry later.",
    ),
    (
        "bad_request",
        "The request was malformed.",
        "Fix the arguments (see the tool schema) and send it again.",
    ),
    (
        "not_found",
        "The key or version does not exist or is not visible to this agent.",
        "Check the id with list_my_keys; otherwise ask the human.",
    ),
    (
        "internal",
        "The server failed on its side.",
        "Retry later. If it keeps happening, tell the human.",
    ),
    (
        "unavailable",
        "The service is not available right now.",
        "Retry later. If it keeps happening, tell the human.",
    ),
    (
        "unauthenticated",
        "The agent token is missing, invalid or expired.",
        "Sign in again to get a new token.",
    ),
    (
        "no_grant",
        "This agent has no grant for that key, version or host.",
        "Do not retry. Ask for the key with request_access and go on with work that does not need it; without that tool, ask the human to give this agent the key.",
    ),
    (
        "not_available",
        "That tool or feature is not available in this deployment.",
        ASK_HUMAN,
    ),
    (
        "tool_off",
        "That tool is switched off for your organization.",
        "Ask the human to switch the tool on in the console.",
    ),
    (
        "relay_only",
        "That key is relay-only for agent sessions: it is never injected into a command.",
        "Send the request through the relay. Only the human can change that in the agent policy.",
    ),
    (
        "relay_host",
        "A key goes only to hosts the human lists for it in the agent policy.",
        "Do not edit files to add hosts; ask the human.",
    ),
    (
        "http_host_not_bound",
        "That host is not approved for the key.",
        "Ask the human to approve the host and start a new session.",
    ),
    (
        "agent_policy",
        "The agent policy does not allow that request.",
        "Do not retry with other values; ask the human to change the policy.",
    ),
    (
        "agent_blocked",
        "A workspace admin blocked this agent for now.",
        "Stop and tell the human. Calls work again when the block ends; no need to sign in again.",
    ),
    (
        "member_removed",
        "The person who connected this agent is no longer a member of the workspace.",
        "Stop and tell the human. This agent can no longer use the workspace's keys.",
    ),
    (
        "account_suspended",
        "The account of the person who connected this agent is suspended.",
        "Stop and tell the human. Signing in again does not help; they can contact Locksmith support.",
    ),
    (
        "workspace_deleted",
        "The workspace this agent belongs to was deleted.",
        "Stop and tell the human. Signing in again does not help; calls work again only if an owner restores the workspace.",
    ),
    (
        "workspace_held",
        "This workspace is paused: an admin or a plan limit has stopped agents for now.",
        "Stop and tell the human. An admin can see why and resume it in the console.",
    ),
    (
        "revoked",
        "This client or session was revoked.",
        "Stop and ask the human.",
    ),
    (
        "expired",
        "The session or lease expired.",
        "Ask the human to start a new session.",
    ),
    (
        "locked",
        "The vault is locked or no session covers this process.",
        "Ask the human to unlock and start a session.",
    ),
    (
        "attestation",
        "The caller is not an attested Locksmith binary.",
        "Use `smith` or the MCP server.",
    ),
    (
        "denied",
        "The request was denied by policy.",
        "Do not retry or look for a workaround; ask the human.",
    ),
    (
        "role",
        "That request is not available to agents.",
        "Use the MCP tools or `smith run`.",
    ),
];

/// Every code with a row, for tests and callers that list them.
pub fn codes() -> impl Iterator<Item = &'static str> {
    TABLE.iter().map(|(c, _, _)| *c)
}

/// Explain `reason`: lower-case it, turn `-` into `_`, and take the first known code it contains.
pub fn lookup(reason: &str) -> Explanation {
    let r = reason.to_lowercase().replace('-', "_");
    TABLE.iter().find(|(code, _, _)| r.contains(code)).map_or(
        Explanation {
            rule: None,
            explanation: "No known rule matches that reason.",
            next_step: ASK_HUMAN,
        },
        |(code, explanation, next_step)| Explanation {
            rule: Some(code),
            explanation,
            next_step,
        },
    )
}

/// What the exact `code` means and the next step, in one text for a person or an agent. `None` for a code with no row.
pub fn sentence(code: &str) -> Option<String> {
    TABLE
        .iter()
        .find(|(c, _, _)| *c == code)
        .map(|(_, explanation, next_step)| format!("{explanation} {next_step}"))
}

/// The tool result body (`rule`, `explanation`, `next_step`).
pub fn to_json(e: &Explanation) -> Value {
    json!({"rule": e.rule, "explanation": e.explanation, "next_step": e.next_step})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_normalized_codes_and_prefers_the_longer_one() {
        assert_eq!(lookup("no_grant").rule, Some("no_grant"));
        assert_eq!(lookup("NO-GRANT: key X").rule, Some("no_grant"));
        assert_eq!(lookup("denied_address").rule, Some("denied_address"));
        assert_eq!(lookup("denied").rule, Some("denied"));
        assert_eq!(
            lookup("short_lived_unknown_or_expired").rule,
            Some("short_lived_unknown_or_expired")
        );
        assert_eq!(lookup("expired").rule, Some("expired"));
        assert_eq!(
            lookup("http_host_not_bound:evil.com").rule,
            Some("http_host_not_bound")
        );
    }

    #[test]
    fn every_gateway_relay_code_has_a_row() {
        for code in [
            "no_grant",
            "denied_address",
            "allowed_origin",
            "expired",
            "unauthenticated",
            "secret_unusable",
            "secret_unavailable",
            "grants_unavailable",
            "short_lived_unknown_or_expired",
            "upstream_timeout",
            "upstream_unreachable",
            "response_withheld",
            "audit_unavailable",
            "denied",
            "bad_request",
            "not_found",
            "audit_failed",
            "upstream_error",
            "internal",
            "unavailable",
            "agent_blocked",
            "member_removed",
            "account_suspended",
            "workspace_deleted",
            "workspace_held",
            "short_lived_unavailable",
            "approval_required",
            "approval_denied",
            "approvals_busy",
            "approval_unavailable",
            "limit_denied",
            "rate_limited",
            "agents_paused",
            "binding_required",
            "binding_unavailable",
            "role_refused",
            "gcp_refused",
            "gcp_identity_missing",
            "gcp_unreachable",
            "host_key_mismatch",
            "user_not_allowed",
            "not_a_login",
            "ssh_key_unusable",
            "aws_identity_missing",
            "sts_unreachable",
            "aws_key_refused",
            "sts_error",
            "unknown_database",
            "sign_in_refused",
            "superuser_refused",
            "query_failed",
            "query_timeout",
            "copy_refused",
            "too_many_queries",
            "access_ended",
            "connection_lost",
            "outcome_unknown",
            "secret_too_short",
            "access_ends_soon",
            "not_asked",
        ] {
            assert_eq!(lookup(code).rule, Some(code), "{code}");
        }
        assert!(codes().count() >= 20);
    }

    #[test]
    fn a_call_waiting_for_approval_is_to_be_sent_again() {
        let e = lookup("approval_required");
        assert!(e.next_step.contains("send exactly the same call again"));
        assert!(!e.explanation.contains("no approver"));
        assert!(!lookup("approval_denied").next_step.contains("again"));
        assert!(sentence("approval_required").is_some_and(|s| s.starts_with(e.explanation)));
        assert_eq!(sentence("nothing_like_that"), None);
    }

    #[test]
    fn unknown_falls_back_and_input_is_never_echoed() {
        let e = lookup("zzz SENTINEL-pasted-text");
        assert_eq!(e.rule, None);
        assert!(e.next_step.contains("Ask the human"));
        let body = to_json(&lookup("no_grant SENTINEL-pasted-text")).to_string();
        assert!(!body.contains("SENTINEL"));
        assert!(!to_json(&e).to_string().contains("SENTINEL"));
    }
}
