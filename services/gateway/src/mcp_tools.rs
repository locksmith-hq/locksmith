//! The gateway's MCP tools, run as the agent behind the verified token: the default-on
//! `list_my_keys`, `relay_http_request` and `explain_block` (m1-remote-mcp task 3.2), and the
//! off-by-default `issue_short_lived_credential` (task 3.3, decision H1-2).
//!
//! No tool returns a stored secret value. `list_my_keys` returns ids, names, modes and origins
//! (the same view as `GET /v1/grants`). `relay_http_request` goes through the very function
//! `/v1/relay` uses ([`crate::relay::handle_as`]), so the grant check, the origin and address
//! guards, the audit events and the response redaction are not re-implemented; its result is
//! the redacted upstream response. `explain_block` looks the caller's refusal code up in the
//! static table shared with the hub (`ls_mcp_server::explain`); it does no I/O.
//!
//! `issue_short_lived_credential` returns a credential the gateway mints ([`crate::short_lived`]),
//! never the stored value: it decrypts nothing and touches no KMS. It needs an unexpired relay
//! grant and a binding for the secret, lives 60 to 900 seconds and never past the grant, and is
//! usable only on `POST /v1/relay` for that one secret. The `credential.issued` audit event (the
//! agent, the secret, the credential's id and expiry) is appended before the credential is
//! stored, so a ledger that cannot take it means nothing was issued (fail closed).

use std::sync::Arc;

use axum::body::to_bytes;
use axum::http::StatusCode;
use bytes::Bytes;
use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResult, JsonObject};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use secrecy::ExposeSecret as _;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::audit::{EventKind, Issued, RelayEvent};
use crate::auth::AgentIdentity;
use crate::grants::{self, Grant, GrantView, KeyName, MODE_RELAY};
use crate::relay::{self, Relay};
use crate::short_lived::{self, MAX_TTL_SECS, MIN_TTL_SECS, StoreError};

/// Default and largest page for `list_my_keys`.
const DEFAULT_LIMIT: usize = 50;
const MAX_LIMIT: usize = 100;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListArgs {
    cursor: Option<String>,
    limit: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExplainArgs {
    reason: String,
}

/// A typed tool error: a fixed code and status, never upstream or internal text.
pub(crate) fn tool_error(code: &str, status: u16) -> CallToolResult {
    ls_mcp_server::error_result(json!({"error": {"code": code, "status": status}}))
}

/// A refusal with the fixed slug of the check it failed, so the agent can fix its arguments.
fn tool_error_reason(code: &str, reason: &str, status: u16) -> CallToolResult {
    ls_mcp_server::error_result(
        json!({"error": {"code": code, "reason": reason, "status": status}}),
    )
}

/// A refusal with a fixed sentence for the person or agent reading it. Never upstream text.
pub(crate) fn tool_error_message(code: &str, status: u16, message: &str) -> CallToolResult {
    ls_mcp_server::error_result(
        json!({"error": {"code": code, "status": status, "message": message}}),
    )
}

/// The refusal for a key this agent holds no grant for, named by an id it did not get from
/// `list_my_keys`.
fn no_grant_for_id() -> CallToolResult {
    tool_error_message(
        "no_grant",
        403,
        "This agent holds no grant for that key. list_my_keys lists the keys it can use, with \
         their ids (sec_...), and request_access asks for one it cannot use yet.",
    )
}

/// The agent's grant for the key named `id`, its public id (`sec_...`, what `list_my_keys`
/// returns and the console shows) or its uuid: the cached one first, then a fresh read, so a grant
/// given since the last read is found. `None` when no grant names it, `Err` when the grants cannot be read.
async fn find_grant(
    relay: &Relay,
    agent: &AgentIdentity,
    id: &str,
) -> Result<Option<Grant>, CallToolResult> {
    let unreadable = |e: grants::GrantError| {
        tracing::warn!(reason = e.as_str(), "agent grants could not be read");
        tool_error("grants_unavailable", 502)
    };
    let Some(key) = KeyName::parse(id) else {
        return Ok(None);
    };
    let cached = relay
        .grants()
        .grants_on(agent.agent_id, vec![key.clone()])
        .await
        .map_err(unreadable)?;
    if let Some(g) = cached.into_iter().next() {
        return Ok(Some(g));
    }
    let fresh = relay
        .grants()
        .grants_on_uncached(agent.agent_id, vec![key])
        .await
        .map_err(unreadable)?;
    Ok(fresh.into_iter().next())
}

/// A fixed slug: 1 to 64 of `a-z` and `_`.
fn slug(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str).filter(|s| {
        !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
    })
}

/// The tool error for every call of an agent blocked from the console. The agent stays connected
/// and signed in, so the text tells the person why and that nothing needs to be redone.
pub(crate) fn blocked_result(block: crate::auth::Block) -> CallToolResult {
    let (code, message) = match block {
        crate::auth::Block::Admin => (
            "agent_blocked",
            "Locksmith has blocked this agent: a workspace admin, or an automatic security response, stopped it. \
    An admin can see why and unblock it in the Locksmith console (Agents page). Calls work again when the block \
    ends or an admin unblocks it; no need to reconnect or sign in again.",
        ),
        crate::auth::Block::Removed => (
            "member_removed",
            "Locksmith refuses this agent: the person who connected it is no longer a member of this workspace, \
    so its agents can no longer use the workspace's keys. Remove this connection. If you were added back, \
    connect again as yourself.",
        ),
        crate::auth::Block::Suspended => (
            "account_suspended",
            "Locksmith refuses this agent: the account of the person who connected it is suspended. No admin of this \
    workspace can change that; the person can contact Locksmith support. Calls work again once the suspension is lifted; no \
    need to reconnect or sign in again.",
        ),
    };
    ls_mcp_server::error_result(json!({"error": {
        "code": code,
        "status": 403,
        "message": message,
    }}))
}

/// The tool error for a call refused before it ran (an unreadable switch).
pub(crate) fn unavailable_result(code: &str) -> CallToolResult {
    tool_error(code, 503)
}

pub(crate) fn parse<T: for<'de> Deserialize<'de>>(args: Option<JsonObject>) -> Result<T, McpError> {
    serde_json::from_value(Value::Object(args.unwrap_or_default()))
        .map_err(|_| McpError::invalid_params("invalid arguments", None))
}

fn key_item(g: &GrantView) -> Value {
    // The public id the console and `smith grants` show; the uuid only from a control plane
    // that does not report one. `relay_http_request` takes either.
    let id = g
        .public_id
        .clone()
        .unwrap_or_else(|| g.secret_id.to_string());
    json!({
        "secret_id": id,
        "name": g.secret_name,
        "project": g.project,
        "environment": g.environment,
        "mode": g.mode,
        "allowed_origin": g.allowed_origin,
        "database": g.database,
        "current_version": g.current_version,
        "grant_expires_at": g.expires_at.and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339).ok()
        }),
    })
}

async fn list_my_keys(
    relay: &Relay,
    agent: &AgentIdentity,
    args: Option<JsonObject>,
) -> Result<CallToolResult, McpError> {
    let a: ListArgs = parse(args)?;
    let limit = a
        .limit
        .map_or(DEFAULT_LIMIT, |l| (l as usize).clamp(1, MAX_LIMIT));
    // The cursor is the control plane's own; text that cannot be one is refused.
    let after = a.cursor.filter(|c| !c.is_empty());
    if after.as_deref().is_some_and(|c| !grants::valid_cursor(c)) {
        return Err(McpError::invalid_params("invalid cursor", None));
    }
    let page = match relay.grants().page(agent.agent_id, limit, after).await {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(reason = e.as_str(), "agent grants could not be read");
            return Ok(tool_error("grants_unavailable", 502));
        }
    };
    let views = grants::grant_views(relay, page.items);
    let items: Vec<Value> = views.iter().map(key_item).collect();
    tracing::info!(grants = views.len(), "agent keys listed over mcp");
    Ok(CallToolResult::structured(
        json!({"items": items, "next_cursor": page.next}),
    ))
}

async fn relay_http_request(
    relay: &Arc<Relay>,
    agent: &AgentIdentity,
    args: Option<JsonObject>,
) -> Result<CallToolResult, McpError> {
    // The tool arguments are the relay's own request shape (`deny_unknown_fields` there too).
    let mut args = args.unwrap_or_default();
    // The key is named by its public id (`sec_...`) or its uuid; the relay takes the uuid. A
    // missing version is the grant's current one.
    let named = args
        .get("secret_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    // A hold that stops the relay refuses before any grant is read: the relay answers it below.
    let relay_held = relay.auth().check_relay().await.is_err();
    if let Some(named) = named.filter(|_| !relay_held) {
        let is_uuid = Uuid::parse_str(&named).is_ok();
        let no_version = args.get("version").is_none_or(Value::is_null);
        // A uuid with a version goes to the relay as it is: it records its own refusal.
        if !is_uuid || no_version {
            match find_grant(relay, agent, &named).await {
                Err(refusal) => return Ok(refusal),
                Ok(None) => return Ok(no_grant_for_id()),
                Ok(Some(g)) => {
                    args.insert("secret_id".to_owned(), json!(g.secret_id));
                    if let (true, Some(v)) = (no_version, g.current_version) {
                        args.insert("version".to_owned(), json!(v));
                    }
                }
            }
        }
    }
    let body = serde_json::to_vec(&Value::Object(args))
        .map_err(|_| McpError::invalid_params("invalid arguments", None))?;
    let limit = relay.options().max_response_body.saturating_mul(2) + 64 * 1024;
    let response = relay::handle_as(
        relay.clone(),
        *agent,
        Uuid::new_v4().to_string(),
        Bytes::from(body),
    )
    .await;
    let status = response.status();
    let bytes = match to_bytes(response.into_body(), limit).await {
        Ok(b) => b,
        Err(_) => return Ok(tool_error("response_withheld", 502)),
    };
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    if status == StatusCode::OK {
        return Ok(CallToolResult::structured(parsed));
    }
    // A refusal carries a fixed slug and a request id, never upstream text.
    let code = slug(parsed.get("error")).unwrap_or("relay_failed");
    Ok(match slug(parsed.get("reason")) {
        Some(reason) => tool_error_reason(code, reason, status.as_u16()),
        // The relay's own sentence: fixed text and at most the bound origin.
        None => {
            let mut error = json!({"code": code, "status": status.as_u16()});
            if let Some(m) = parsed.get("message").filter(|m| m.is_string()) {
                error["message"] = m.clone();
            }
            if let Some(id) = parsed.get("approval_id").filter(|i| i.is_string()) {
                error["approval_id"] = id.clone();
            }
            if let Some(url) = parsed.get("approval_url").filter(|u| u.is_string()) {
                error["approval_url"] = url.clone();
            }
            ls_mcp_server::error_result(json!({ "error": error }))
        }
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckArgs {
    approval_id: String,
    wait_seconds: Option<u64>,
}

/// How a held call or a request for access of this agent stands, waiting for the person when asked to.
async fn check_approval(
    relay: &Relay,
    agent: &AgentIdentity,
    args: Option<JsonObject>,
) -> Result<CallToolResult, McpError> {
    let a: CheckArgs = parse(args)?;
    let wait = a.wait_seconds.unwrap_or(0);
    if wait > crate::approvals::MAX_WAIT_SECS {
        return Err(McpError::invalid_params("invalid arguments", None));
    }
    let status = match relay.approvals() {
        Some(source) => {
            crate::approvals::wait_for(
                source.as_ref(),
                agent.agent_id,
                &a.approval_id,
                std::time::Duration::from_secs(wait),
            )
            .await
        }
        None => None,
    };
    use crate::approvals::Status;
    let access = crate::access_requests::is_request_id(&a.approval_id);
    // An MCP server is no key of list_my_keys: the agent hears where it is.
    let server = match (status, relay.approvals()) {
        (Some(Status::Approved), Some(source)) if access => {
            source.opened_server(agent.agent_id, &a.approval_id).await
        }
        _ => None,
    };
    if let Some(name) = server {
        return Ok(CallToolResult::structured(json!({
            "status": Status::Approved.as_str(),
            "next_step": format!(
                "The MCP server is open to you now, until the access ends, at /mcp/upstream/{name} on this gateway's \
                 address. If you are connected to it, list its tools again; if not, tell your user to add it there."
            ),
        })));
    }
    Ok(match status {
        None => tool_error("approval_unavailable", 502),
        Some(Status::Unknown) => tool_error_message(
            "not_found",
            404,
            "This agent has no approval with that id. Use the approval_id that approval_required gave, or the \
             request_id that request_access gave.",
        ),
        Some(s) => CallToolResult::structured(json!({
            "status": s.as_str(),
            "next_step": match (s, access) {
                (Status::Approved, false) => "Send exactly the same call again now.",
                (Status::Approved, true) => {
                    "The access works now, until it ends: list_my_keys shows the keys and when. Go on with what needed it."
                }
                (Status::Denied, false) => {
                    "A person denied the call. Do not retry or look for a workaround; ask your user what to do instead."
                }
                (Status::Denied, true) => {
                    "A person said no to this access. Do not ask again or look for a workaround; ask your user what to \
                     do instead."
                }
                (Status::Expired, false) => {
                    "This approval lets nothing through any more. If the call is still needed, send it again to ask anew."
                }
                (Status::Expired, true) => {
                    "There is no access from this request: it ended, was taken back, or nobody answered in time. If you \
                     still need it, ask again with request_access."
                }
                (_, false) => {
                    "Nobody has decided yet. Tell your user it waits for approval in the Locksmith console, then check again."
                }
                (_, true) => {
                    "Nobody has decided yet. Go on with work that does not need it, then check again."
                }
            },
        })),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueArgs {
    /// The key's public id (`sec_...`) or its uuid.
    secret_id: String,
    job: String,
    ttl_secs: u32,
}

/// A job label: 1 to 128 of `A-Z a-z 0-9 . _ : / -` (the input schema's pattern). It is echoed
/// back in `scope` only; never logged or audited.
fn valid_job(job: &str) -> bool {
    (1..=128).contains(&job.len())
        && job
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
}

async fn issue_short_lived_credential(
    relay: &Relay,
    agent: &AgentIdentity,
    args: Option<JsonObject>,
) -> Result<CallToolResult, McpError> {
    let a: IssueArgs = parse(args)?;
    if !(MIN_TTL_SECS..=MAX_TTL_SECS).contains(&a.ttl_secs) || !valid_job(&a.job) {
        return Err(McpError::invalid_params("invalid arguments", None));
    }
    let now = OffsetDateTime::now_utc();
    // The same grant the relay will check: an unexpired relay grant for this secret. The
    // credential never outlives the longest such grant.
    let key: Vec<KeyName> = KeyName::parse(&a.secret_id).into_iter().collect();
    let grants = match relay.grants().grants_on(agent.agent_id, key).await {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(reason = e.as_str(), "agent grants could not be read");
            return Ok(tool_error("grants_unavailable", 502));
        }
    };
    let Some(secret_id) = grants.first().map(|g| g.secret_id) else {
        return Ok(tool_error("no_grant", 403));
    };
    let matching: Vec<Option<OffsetDateTime>> = grants
        .iter()
        .filter(|g| g.secret_id == secret_id && g.mode == MODE_RELAY && g.active_at(now))
        .map(|g| g.expires_at)
        .collect();
    if matching.is_empty() {
        return Ok(tool_error("no_grant", 403));
    }
    let grant_expires = if matching.iter().any(Option::is_none) {
        None
    } else {
        matching.into_iter().flatten().max()
    };
    // A credential for a secret the gateway cannot relay would be useless: refuse it, saying why
    // (the secret has no relay binding: nowhere it may be sent), not a bare `denied`.
    let bindings = relay.bindings();
    if bindings.relay_for(secret_id).is_none()
        && bindings.aws_for_secret(secret_id).is_none()
        && bindings.gcp_for_secret(secret_id).is_none()
    {
        return Ok(tool_error_message(
            "no_relay_binding",
            409,
            "This secret has no relay binding yet, so there is nowhere it may be sent: add a gateway binding for it, then ask again.",
        ));
    }
    let expires_at = short_lived::expiry(now, a.ttl_secs, grant_expires);
    let minted = match relay
        .short_lived()
        .mint(agent.agent_id, agent.org_id, secret_id, expires_at, now)
        .await
    {
        Ok(m) => m,
        Err(StoreError::TooMany) => return Ok(tool_error("too_many_credentials", 429)),
        Err(StoreError::Rng) => return Ok(tool_error("internal", 500)),
        Err(StoreError::Unavailable) => {
            tracing::warn!(
                "short-lived credential refused: the shared credential store did not answer"
            );
            return Ok(tool_error("short_lived_unavailable", 503));
        }
        Err(StoreError::NotShared) => {
            tracing::warn!(
                "short-lived credential refused: the gateway runs as several instances and no shared credential store is configured"
            );
            return Ok(tool_error("short_lived_unavailable", 503));
        }
    };
    let scope = minted.scope;
    // Audit first: if the ledger does not take the issue, the credential is never stored.
    let event = RelayEvent {
        kind: EventKind::CredentialIssued,
        agent_id: agent.agent_id,
        secret_id,
        version: 0,
        method: None,
        host: None,
        port: None,
        status: None,
        attempt_id: None,
        issued: Some(Issued {
            credential_id: scope.credential_id,
            expires_at: expires_at.unix_timestamp(),
        }),
        session: agent.session,
        internal: false,
        refused_by: None,
        approval_id: None,
    };
    if let Err(e) = relay.audit().append(event).await {
        tracing::error!(agent_id = %agent.agent_id, secret_id = %secret_id, error.message = %e, "credential.issued event not appended; nothing issued");
        return Ok(tool_error("audit_unavailable", 503));
    }
    if let Err(e) = relay.short_lived().insert(&minted, now).await {
        tracing::warn!(
            ?e,
            "short-lived credential not stored after its audit event"
        );
        return Ok(match e {
            StoreError::TooMany => tool_error("too_many_credentials", 429),
            _ => tool_error("short_lived_unavailable", 503),
        });
    }
    let Ok(expires) = expires_at.format(&Rfc3339) else {
        return Ok(tool_error("internal", 500));
    };
    tracing::info!(
        credential_id = %scope.credential_id,
        secret_id = %secret_id,
        expires_at = expires_at.unix_timestamp(),
        "short-lived credential issued"
    );
    Ok(CallToolResult::structured(json!({
        "credential": minted.token().expose_secret(),
        "credential_id": scope.credential_id,
        "expires_at": expires,
        "scope": format!("relay secret_id={} job={}", a.secret_id, a.job),
    })))
}

/// Run tool `name` as `agent`. `Err` is a protocol error (bad arguments, unknown
/// tool); a refused or failed relay is an `Ok` tool error.
pub(crate) async fn call(
    relay: Option<&Arc<Relay>>,
    agent: &AgentIdentity,
    name: &str,
    args: Option<JsonObject>,
) -> Result<CallToolResult, McpError> {
    if name == "explain_block" {
        let a: ExplainArgs = parse(args)?;
        return Ok(CallToolResult::structured(ls_mcp_server::explain::to_json(
            &ls_mcp_server::explain::lookup(&a.reason),
        )));
    }
    let Some(relay) = relay else {
        return Ok(tool_error("unavailable", 503));
    };
    match name {
        "list_my_keys" => list_my_keys(relay, agent, args).await,
        "relay_http_request" => relay_http_request(relay, agent, args).await,
        "query_database" => crate::pg::query_database(relay, agent, args).await,
        "check_approval" => check_approval(relay, agent, args).await,
        "request_access" => crate::access_requests::request_access(relay, agent, args).await,
        // Reached only when the switch is on (`mcp_endpoint` authorizes against the registry).
        "issue_short_lived_credential" => issue_short_lived_credential(relay, agent, args).await,
        _ => Err(McpError::invalid_params("unknown tool", None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Block;

    fn error_of(r: &CallToolResult) -> Value {
        let text = serde_json::to_value(r).unwrap()["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_owned();
        serde_json::from_str(text.strip_prefix(ls_mcp_server::ERROR_PREFIX).unwrap()).unwrap()
    }

    /// L1 of self-host trial 7: an agent whose person left the workspace is not told an admin
    /// blocked it, nor that it needs nothing redone.
    #[test]
    fn a_removed_members_agent_is_told_its_person_left() {
        let removed = error_of(&blocked_result(Block::Removed))["error"].clone();
        assert_eq!(removed["code"], "member_removed");
        let text = removed["message"].as_str().unwrap();
        assert!(text.contains("no longer a member"), "{text}");
        assert!(!text.contains("admin blocked"), "{text}");
        assert!(!text.contains("no need to reconnect"), "{text}");
        let blocked = error_of(&blocked_result(Block::Admin))["error"].clone();
        assert_eq!(blocked["code"], "agent_blocked");
        let suspended = error_of(&blocked_result(Block::Suspended))["error"].clone();
        assert_eq!(suspended["code"], "account_suspended");
        let text = suspended["message"].as_str().unwrap();
        assert!(!text.contains("Agents page"), "{text}");
    }
}
