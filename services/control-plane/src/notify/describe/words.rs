//! Small parts of the wording.

use super::*;

/// "3 issues have been open": what SCIM or single sign-on refused, as the start of a sentence.
pub(super) fn open_issues(count: Option<u64>) -> String {
    match count {
        Some(n) if n > 1 => format!("{n} issues have been open"),
        _ => "An issue has been open".to_owned(),
    }
}

/// Who a hold came from, by its key's owner: a hold is named for the service that placed it.
pub(super) fn hold_source<'a>(hold: Option<&str>, who: &'a str) -> &'a str {
    match hold.and_then(|k| k.split_once('.')).map(|(owner, _)| owner) {
        Some("billing") => "Billing",
        Some("security") => "Security",
        Some("admin") => who,
        _ => "Locksmith",
    }
}

/// How much a refused call needs someone. A key on its way to a host it is not for, or to an internal address, is worth a
/// look; any other refusal (no grant, a limit, a pause) is the gateway doing its job.
pub(super) fn relay_denied_level(reason: Option<&str>) -> Level {
    match reason {
        Some("denied" | "denied_address") => Level::Action,
        _ => Level::Info,
    }
}

/// Why the gateway refused a request, in words, from the event's reason.
pub(super) fn refusal(reason: Option<&str>) -> &'static str {
    match reason {
        Some("no_grant") => "The agent has no grant for this secret.",
        Some("denied_address") => {
            "The host is on a private or internal address, which only a binding to one of this install's internal hosts may reach."
        }
        Some("grants_unavailable") => "The gateway could not read the agent's grants.",
        Some("denied") => {
            "The URL's host is not the one this secret is bound to, or the secret has no binding."
        }
        Some("limit_denied") => "The limits set for this agent do not allow the request.",
        Some("rate_limited") => {
            "The agent used up the number of requests its limits allow for now."
        }
        Some("approval_required") => "Its limits ask for a person's approval first.",
        Some("approval_denied") => "A person denied this request.",
        Some("approvals_busy") => {
            "It needs approval, and too many of its requests are waiting for one already."
        }
        Some("binding_required") => {
            "The secret is in a production environment and has no binding yet. An owner or admin binds it to a host first."
        }
        Some("binding_unavailable") => {
            "The secret's first binding could not be saved. The agent can try again."
        }
        _ => "The gateway refused it. Check the agent's grants if it should have worked.",
    }
}
