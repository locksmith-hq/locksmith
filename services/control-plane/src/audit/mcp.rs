//! MCP servers, their tools and rules.

use super::*;

/// An MCP server change (`mcp.server_added`, `mcp.server_changed`, `mcp.server_removed`,
/// `mcp.steward_changed`): the org and the server's id. Never its URL, header or template.
pub fn mcp_server_changed(kind: Code, actor: Actor, org_id: Uuid, server_id: Uuid) -> Event {
    admin(
        kind,
        actor,
        Target::Org(org_id),
        Attrs::new().id(attr::SERVER_ID, server_id),
    )
}

/// `mcp.server_checked`: the gateway tried a server with its credential. `reason` when it failed.
pub fn mcp_server_checked(
    actor: Actor,
    org_id: Uuid,
    secret_id: Option<Uuid>,
    server_id: Option<Uuid>,
    reason: Option<ls_audit::Text>,
) -> Event {
    let mut attrs = Attrs::new();
    if let Some(id) = secret_id {
        attrs = attrs.id(attr::SECRET_ID, id);
    }
    if let Some(id) = server_id {
        attrs = attrs.id(attr::SERVER_ID, id);
    }
    let failed = reason.is_some();
    if let Some(r) = reason {
        attrs = attrs.text(attr::REASON, r);
    }
    Event {
        kind: kind::MCP_SERVER_CHECKED,
        actor,
        target: Some(Target::Org(org_id)),
        outcome: if failed { outcome::ERROR } else { outcome::OK },
        attrs,
    }
}

/// `mcp.server_needs_attention`: a server stopped working because its secret was deleted.
pub fn mcp_server_secret_deleted(
    actor: Actor,
    org_id: Uuid,
    server_id: Uuid,
    secret_id: Uuid,
) -> Event {
    Event {
        kind: kind::MCP_SERVER_NEEDS_ATTENTION,
        actor,
        target: Some(Target::Org(org_id)),
        outcome: outcome::OK,
        attrs: Attrs::new()
            .id(attr::SERVER_ID, server_id)
            .id(attr::SECRET_ID, secret_id)
            .text(
                attr::REASON,
                Text::parse("secret_deleted").expect("a fixed reason"),
            ),
    }
}

/// An authorized hub app (`mcp.connection_authorized`, `_changed`, `_removed`, `_token_reused`): the
/// org and the connection's id. Never a token, code or the app's redirect.
pub fn mcp_connection(kind: Code, actor: Actor, org_id: Uuid, connection_id: Uuid) -> Event {
    admin(
        kind,
        actor,
        Target::Org(org_id),
        Attrs::new().id(attr::CONNECTION_ID, connection_id),
    )
}

/// A change by an authorized hub app that waits for a person (`mcp.call_held`), their decision (`mcp.call_approved`,
/// `mcp.call_denied`), or its end without one (`mcp.call_expired`): the org, the approval's id as `request_id`, the
/// connection and the tool. Never the call's arguments.
pub fn mcp_call_approval(
    kind: Code,
    actor: Actor,
    org_id: Uuid,
    approval_id: Uuid,
    connection_id: Uuid,
    tool: &str,
) -> Event {
    admin(
        kind,
        actor,
        Target::Org(org_id),
        Attrs::new()
            .id(attr::REQUEST_ID, approval_id)
            .id(attr::CONNECTION_ID, connection_id)
            .code(
                attr::TOOL,
                ls_mcp_server::access::HUB_TOOL_ACCESS
                    .iter()
                    .find(|(n, _, _)| *n == tool)
                    .and_then(|(n, _, _)| Code::try_new(n).ok())
                    .unwrap_or(Code::new("unknown")),
            ),
    )
}

/// `mcp.server_needs_attention`: agents with access kept failing to reach the server, so it is disconnected.
pub fn mcp_server_disconnected(actor: Actor, org_id: Uuid, server_id: Uuid) -> Event {
    mcp_server_needs_attention(actor, org_id, server_id, "disconnected")
}

/// `mcp.server_needs_attention` with why (`reason`): `disconnected` (agents could not reach it),
/// `credential_refused` (it refused the credential Locksmith holds for it: its own sign-in ended at its vendor) or
/// `skill_withheld` (a skill file held that credential, so the gateway withheld it).
pub fn mcp_server_needs_attention(
    actor: Actor,
    org_id: Uuid,
    server_id: Uuid,
    reason: &'static str,
) -> Event {
    Event {
        kind: kind::MCP_SERVER_NEEDS_ATTENTION,
        actor,
        target: Some(Target::Org(org_id)),
        outcome: outcome::OK,
        attrs: Attrs::new()
            .id(attr::SERVER_ID, server_id)
            .text(attr::REASON, Text::parse(reason).expect("a fixed reason")),
    }
}

/// The server at `slug` whose owners and admins are due to be told that one of its skill files held its stored
/// credential and was withheld: at most once a day per server (`skill_alerted_at`, migration 0148). The caller then
/// appends [`mcp_server_needs_attention`] (reason `skill_withheld`) for it.
///
/// Call it before any [`append`] in the transaction: every path locks `mcp_servers` first and the org's audit head
/// second, so two of them never wait on each other.
pub async fn claim_skill_alert(
    c: &mut PgConnection,
    org_id: Uuid,
    slug: &str,
) -> Result<Option<Uuid>, sql::Error> {
    sql::query_scalar(
        "UPDATE mcp_servers SET skill_alerted_at = now() WHERE org_id = $1 AND slug = $2 \
         AND (skill_alerted_at IS NULL OR skill_alerted_at < now() - interval '1 day') RETURNING id",
    )
    .bind(org_id)
    .bind(slug)
    .fetch_optional(&mut *c)
    .await
}

/// `mcp.server_reconnected`: a disconnected server works again.
pub fn mcp_server_reconnected(actor: Actor, org_id: Uuid, server_id: Uuid) -> Event {
    Event {
        kind: kind::MCP_SERVER_RECONNECTED,
        actor,
        target: Some(Target::Org(org_id)),
        outcome: outcome::OK,
        attrs: Attrs::new().id(attr::SERVER_ID, server_id),
    }
}

/// Writes `mcp.server_needs_attention` (reason `disconnected`) when the server went from connected to disconnected and
/// `mcp.server_reconnected` when it came back, from its `disconnected_at` before and after a write. The caller holds
/// the server's row lock and read `before` under it. A server that keeps dropping out is told about at most once every
/// six hours (`disconnect_alerted_at`, migration 0095), and its reconnect only when that disconnect was told.
pub async fn mcp_server_link_changed(
    c: &mut PgConnection,
    actor: Actor,
    org_id: Uuid,
    server_id: Uuid,
    before: Option<OffsetDateTime>,
    after: Option<OffsetDateTime>,
) -> Result<(), sql::Error> {
    let event = match (before, after) {
        (None, Some(_)) => {
            let told = sql::query(
                "UPDATE mcp_servers SET disconnect_alerted_at = now() WHERE id = $1 \
                 AND (disconnect_alerted_at IS NULL OR disconnect_alerted_at < now() - interval '6 hours')",
            )
            .bind(server_id)
            .execute(&mut *c)
            .await?;
            if told.rows_affected() == 0 {
                return Ok(());
            }
            // A server that refuses its own credential is reachable: its sign-in at its vendor ended.
            let outcome: Option<String> =
                sql::query_scalar("SELECT check_outcome FROM mcp_servers WHERE id = $1")
                    .bind(server_id)
                    .fetch_optional(&mut *c)
                    .await?
                    .flatten();
            match outcome.as_deref() {
                Some("upstream_unauthorized" | "upstream_oauth_required") => {
                    mcp_server_needs_attention(actor, org_id, server_id, "credential_refused")
                }
                _ => mcp_server_disconnected(actor, org_id, server_id),
            }
        }
        (Some(since), None) => {
            let told: Option<bool> = sql::query_scalar(
                "SELECT disconnect_alerted_at >= $2 FROM mcp_servers WHERE id = $1",
            )
            .bind(server_id)
            .bind(since)
            .fetch_optional(&mut *c)
            .await?
            .flatten();
            if told != Some(true) {
                return Ok(());
            }
            mcp_server_reconnected(actor, org_id, server_id)
        }
        _ => return Ok(()),
    };
    append(c, org_id, &event).await?;
    Ok(())
}

/// `mcp.tool_reviewed`: who set which tool's risk.
pub fn mcp_tool_reviewed(
    actor: Actor,
    org_id: Uuid,
    server_id: Uuid,
    tool: ls_audit::Text,
    risk: ls_audit::Text,
) -> Event {
    admin(
        kind::MCP_TOOL_REVIEWED,
        actor,
        Target::Org(org_id),
        Attrs::new()
            .id(attr::SERVER_ID, server_id)
            .text(attr::TOOL, tool)
            .text(attr::RISK, risk),
    )
}

/// An access rule added or removed (`mcp.rule_added`, `mcp.rule_removed`): the server, the rule,
/// whom it is for and its effect.
pub fn mcp_rule_changed(
    kind: Code,
    actor: Actor,
    org_id: Uuid,
    server_id: Uuid,
    rule_id: Uuid,
    subject: ls_audit::Text,
    effect: ls_audit::Text,
) -> Event {
    admin(
        kind,
        actor,
        Target::Org(org_id),
        Attrs::new()
            .id(attr::SERVER_ID, server_id)
            .id(attr::RULE_ID, rule_id)
            .text(attr::SUBJECT, subject)
            .text(attr::EFFECT, effect),
    )
}

/// A request opened or decided (`mcp.request_opened`, `mcp.request_decided`): the request, and
/// the server when it names one.
pub fn mcp_request_changed(
    kind: Code,
    actor: Actor,
    org_id: Uuid,
    request_id: Uuid,
    server_id: Option<Uuid>,
) -> Event {
    let mut attrs = Attrs::new().id(attr::REQUEST_ID, request_id);
    if let Some(server_id) = server_id {
        attrs = attrs.id(attr::SERVER_ID, server_id);
    }
    admin(kind, actor, Target::Org(org_id), attrs)
}

/// `mcp.request_decided` with what became of the request (`decision`: `approved`, `denied`, `withdrawn`,
/// `expired` or `connected`), so the fan-out tells the people who asked what happened, not what the row says later.
pub fn mcp_request_decided(
    actor: Actor,
    org_id: Uuid,
    request_id: Uuid,
    server_id: Option<Uuid>,
    decision: &'static str,
) -> Event {
    let mut attrs = Attrs::new()
        .id(attr::REQUEST_ID, request_id)
        .code(attr::DECISION, ls_audit::Code::new(decision));
    if let Some(server_id) = server_id {
        attrs = attrs.id(attr::SERVER_ID, server_id);
    }
    admin(kind::MCP_REQUEST_DECIDED, actor, Target::Org(org_id), attrs)
}

/// `mcp.call`: one remote MCP tool call by `user` in `org_id`. Only the layer, the tool name
/// (a registry name, or `unknown`), the outcome and a static `reason` are recorded: never the
/// call's arguments or result.
pub fn mcp_call(
    user: Uuid,
    org_id: Uuid,
    layer: Code,
    tool: Code,
    outcome: Code,
    reason: Option<Code>,
) -> Event {
    let mut attrs = Attrs::new().code(attr::LAYER, layer).code(attr::TOOL, tool);
    if let Some(r) = reason {
        attrs = attrs.code(attr::REASON, r);
    }
    Event {
        kind: kind::MCP_CALL,
        actor: Actor::User(user),
        target: Some(Target::Org(org_id)),
        outcome,
        attrs,
    }
}

/// `mcp.issuer_revoke`: the issuer-side consent revoke that follows a hub MCP client revoke
/// (task 4.2). `outcome` is `ok` or `error`; a failure carries a static `reason` and nothing
/// the issuer said.
pub fn mcp_issuer_revoke(actor: Actor, org_id: Uuid, outcome: Code, reason: Option<Code>) -> Event {
    let mut attrs = Attrs::new().code(attr::LAYER, Code::new("hub"));
    if let Some(r) = reason {
        attrs = attrs.code(attr::REASON, r);
    }
    Event {
        kind: kind::MCP_ISSUER_REVOKE,
        actor,
        target: Some(Target::Org(org_id)),
        outcome,
        attrs,
    }
}

/// Host name of an OIDC issuer URL, if it is one the ledger accepts. The issuer is the only
/// identity attribute recorded besides the user id: no subject, email, token or claim text.
pub(super) fn issuer_host(issuer: &str) -> Option<Host> {
    // `http::Uri` keeps the brackets of an IPv6 literal (`[::1]`), which `Host::parse` accepts;
    // splitting the authority on ':' by hand dropped such issuers from the ledger.
    let uri: http::Uri = issuer.parse().ok()?;
    Host::parse(uri.authority()?.host()).ok()
}
