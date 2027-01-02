//! Calling the API and the gateway, and what their refusals mean.

use super::*;

pub(super) fn client() -> Result<reqwest::blocking::Client> {
    let err = || fail("cannot build the HTTP client");
    ls_http::blocking_builder()
        .map_err(|_| err())?
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(45))
        .build()
        .map_err(|_| err())
}

/// Send one request to the control plane or the gateway, under an id both ends log. With `LOCKSMITH_LOG=debug` the
/// outcome goes to stderr (never stdout, which holds the answer or the MCP protocol): the call's name, the status or
/// failure, how long it took and the id to look for in the server's log. Never a URL, header or body.
pub(super) fn send(
    call: &'static str,
    request: reqwest::blocking::RequestBuilder,
) -> Result<reqwest::blocking::Response> {
    let id = uuid::Uuid::new_v4();
    let started = std::time::Instant::now();
    let sent = request.header("x-request-id", id.to_string()).send();
    if debug_on() {
        let outcome = match &sent {
            Ok(resp) => format!("answered {}", resp.status().as_u16()),
            Err(e) => format!("failed ({})", ls_http::error_type(e)),
        };
        // The gateway numbers some calls itself; its answer then carries the id its log has.
        let id = sent
            .as_ref()
            .ok()
            .and_then(|r| r.headers().get("x-request-id")?.to_str().ok()?.parse().ok())
            .unwrap_or(id);
        eprintln!(
            "locksmith debug: {call} {outcome} in {} ms, request_id={id}",
            started.elapsed().as_millis()
        );
    }
    sent.map_err(|e| transport(&e))
}

fn debug_on() -> bool {
    std::env::var("LOCKSMITH_LOG").is_ok_and(|v| v.eq_ignore_ascii_case("debug"))
}

/// Bounded read of a response body into a zeroizing buffer.
pub(super) fn read_body(resp: reqwest::blocking::Response) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::new());
    resp.take(MAX_RESPONSE + 1)
        .read_to_end(&mut buf)
        .map_err(|_| fail("the server response could not be read"))?;
    if buf.len() as u64 > MAX_RESPONSE {
        return Err(fail("the server response is too large"));
    }
    Ok(buf)
}

pub(super) fn transport(e: &reqwest::Error) -> Error {
    fail(if e.is_timeout() {
        "request timed out"
    } else if e.is_connect() {
        "cannot connect to the server"
    } else {
        "request failed"
    })
}

/// Fixed slug from a gateway/control-plane error body (`{"error": "slug"}`, or a problem's
/// `type`, `urn:locksmith:problem:<slug>`); never other text.
pub fn error_slug(body: &[u8]) -> String {
    let v = serde_json::from_slice::<Value>(body).ok();
    let field = |name: &str| {
        v.as_ref()
            .and_then(|v| v.get(name))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let slug = field("error")
        .or_else(|| {
            field("type").map(|t| t.strip_prefix(PROBLEM_URN).map(str::to_owned).unwrap_or(t))
        })
        .unwrap_or_default();
    let ok = !slug.is_empty()
        && slug.len() <= 48
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if ok { slug } else { "unknown".to_owned() }
}

/// The prefix of a control plane problem's `type`.
const PROBLEM_URN: &str = "urn:locksmith:problem:";

/// The gateway's answer while an admin has paused every agent of the org (T8).
pub const AGENTS_PAUSED: &str = "agents_paused";

/// What a hold reads as: the hold first, then the code, so `smith relay` says the workspace is paused instead of
/// leading with an HTTP status (self-host trial 8).
pub(super) const WORKSPACE_HELD: &str = "this workspace is paused: an admin or a plan limit has stopped agents for \
     now; an admin can see why and resume it in the console";

pub(super) fn http_fail(status: reqwest::StatusCode, body: &[u8], what: &str) -> Error {
    let held =
        status.as_u16() == 423 || (status.as_u16() == 403 && error_slug(body) == "workspace_held");
    if held {
        return Error {
            kind: ErrorKind::Failure,
            message: format!(
                "{what} refused: {WORKSPACE_HELD} ({} {})",
                status.as_u16(),
                error_slug(body)
            ),
        };
    }
    let hint = match status.as_u16() {
        401 => " (token or enrollment secret not accepted)",
        403 if error_slug(body) == "agent_blocked" => {
            " (an admin blocked this agent; an admin can unblock it on the Agents page)"
        }
        403 if error_slug(body) == "member_removed" => {
            " (the person who connected this agent is no longer a member of this workspace, so it \
             can no longer use the workspace's keys; if you were added back, sign in again)"
        }
        403 if matches!(
            error_slug(body).as_str(),
            "account_suspended" | "account-suspended"
        ) =>
        {
            " (the account of the person who connected this agent is suspended; signing in again does \
             not help, contact Locksmith support)"
        }
        403 if error_slug(body) == "workspace_deleted" => {
            " (this workspace was deleted; its agents work again only if an owner restores it)"
        }
        403 if error_slug(body) == AGENTS_PAUSED => {
            " (an admin paused this workspace's agents; ask them to resume agents)"
        }
        403 if error_slug(body) == "no_grant" => {
            " (not granted: ask an owner or admin to give this agent access to the key; `smith grants` \
             lists what it may use)"
        }
        403 if error_slug(body) == "approval_required" => {
            " (waiting for a person: this call needs an approval; send it again once it is approved)"
        }
        403 if error_slug(body) == "approval_denied" => {
            " (a person denied this call; ask them before trying anything else)"
        }
        403 if error_slug(body) == "limit_denied" => {
            " (the grant's rules do not allow this method or path; an owner or admin can change them on \
             the Grants page)"
        }
        403 if error_slug(body) == "host_key_mismatch" => {
            " (nothing was signed: the server that answered is not the one saved for this key; an owner or admin checks \
             the server's key in the console if it was replaced)"
        }
        403 if error_slug(body) == "user_not_allowed" => {
            " (nothing was signed: this key logs in as another user; `smith ssh list` shows which)"
        }
        403 if error_slug(body) == "not_a_login" => {
            " (nothing was signed: these keys only log in to their own server)"
        }
        502 if error_slug(body) == "ssh_key_unusable" => {
            " (nothing was signed: the saved private key does not belong to the public key saved with this server; an \
             owner or admin adds the server again in the console)"
        }
        403 if error_slug(body) == "vend_disabled" => {
            " (this key's binding does not hand credentials to agents; an owner or admin can turn that on \
             on the Bindings page, or send the call with `smith relay`)"
        }
        403 if error_slug(body) == "grant_not_enforceable" => {
            " (the access given is narrower than these credentials can be held to; send the call with \
             `smith relay`, or ask an owner or admin for full access)"
        }
        403 if error_slug(body) == "access_ends_soon" => {
            " (this agent's access ends in less than 15 minutes, and AWS makes no credentials that short; ask for more \
             time in the console, under Approvals)"
        }
        400 if error_slug(body) == "binding_ambiguous" => {
            " (this agent can use more than one: name one with --secret-id; `smith grants` lists them)"
        }
        429 if error_slug(body) == "approvals_busy" => {
            " (too many calls already wait for an approval; try again once some are answered)"
        }
        429 => " (too many calls: wait a moment and try again)",
        502 if error_slug(body) == "secret_too_short" => {
            " (nothing was sent: the key's value is shorter than 8 characters, too short to keep out of \
             answers; store its full value as a new version)"
        }
        502 if error_slug(body) == "secret_unusable" => {
            " (nothing was sent: the key's value does not fit the way it is bound; check its value and \
             its binding)"
        }
        502 if error_slug(body) == "response_withheld" => {
            " (the service answered, but the answer could not be made safe to show)"
        }
        403 if error_slug(body) == "denied_address" => {
            " (refused: the URL's host resolves to a private or internal address; on a self-hosted \
             install an owner can list it in LOCKSMITH_INTERNAL_HOSTS and bind the key to it)"
        }
        403 if error_slug(body) == "binding_required" => {
            " (refused: this key is in a production environment and has no binding yet; an owner or \
             admin binds it to its service on the Bindings page)"
        }
        // `denied`: the URL's host is not the one bound to the key.
        403 if what == "relay" => {
            " (refused: check that the URL's host is the one bound to the key; `smith grants` shows that host. To use the key with another host, such as a \
             self-hosted GitLab, a workspace owner or admin binds it to that host on the Bindings \
             page; a self-hosted install also lists an internal host in \
             LOCKSMITH_INTERNAL_HOSTS)"
        }
        403 if what == "kms" => {
            " (refused: check that this agent has a grant on the key for this operation, and that \
             the key is enabled)"
        }
        404 if what == "kms" && error_slug(body) == "key_not_found" => {
            " (no such key in this workspace: use the key's id from the console)"
        }
        403 => " (refused)",
        _ => "",
    };
    Error {
        kind: ErrorKind::Failure,
        message: format!(
            "{what} failed: {} {}{hint}",
            status.as_u16(),
            error_slug(body)
        ),
    }
}
