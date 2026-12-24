//! Held tool calls (owner decision 2026-12-15).
//!
//! A tool whose rule waits for a person (`approve`) is listed to the agent, but its calls are held: an MCP client gives
//! up long before a person answers, so the gateway refuses the call at once and asks here. The control plane answers
//! with what to do:
//!
//! * `pass`: a person approved this call (once, for these exact arguments) or this tool (for a while), or the rules
//!   changed and the tool is allowed now. The gateway lets the call through. A pass for one call is used up here.
//! * `waiting`: a request is open for a person to decide. The first held call opens it (the agent's person asks), and
//!   the same call again while it is open joins it. The people who may decide are told (`mcp.request_opened`).
//! * `denied`: a person denied this call in the last hour.
//! * `no_approver`: the agent is an agent identity, with no person to ask for it.
//! * `hidden`: the tool is not the agent's to call any more.
//! * `busy`: the agent has too many requests open already.
//!
//! The gateway tells the agent in plain words, and names the request so the agent can tell its person where to look.

use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{
    approvals_on, caller_of, eval_rules, load_server, server_on, stored_tool, tool_name_ok,
};
use crate::api::extract::{ApiJson, ApiPath};
use crate::api::responses::InternalWriteErrors;
use crate::app::AppState;
use crate::audit;
use crate::auth::ServiceOrgBinding;
use crate::db::sql::{self, Row};
use crate::mcp_access::{self, Decision};
use crate::problem::ApiError;

/// Most requests one agent may have open at once.
pub const MAX_OPEN_PER_AGENT: i64 = 20;
/// How long a held call waits for a person before the request closes.
pub const OPEN_HOURS: i64 = 24;
/// How long a denial answers the same call again without a new request.
pub const DENIED_MINUTES: i64 = 60;
/// Longest stored preview of the arguments, as JSON text.
pub const MAX_PREVIEW: usize = 4000;
/// Most arguments named in a preview.
pub const MAX_PREVIEW_KEYS: usize = 20;

/// A held call: who called which tool with what. Never the arguments themselves: their SHA-256, and a preview the
/// gateway made with anything that looks like a credential masked.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HeldCall {
    pub agent_id: Uuid,
    /// The tool's name.
    pub tool: String,
    /// SHA-256 of the call's arguments as the agent sent them (JSON text), lowercase hex.
    pub args_sha256: String,
    /// The arguments' names and short values, for the person deciding. At most 20 names and 4000 characters.
    #[schema(value_type = Object)]
    pub args_preview: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HeldOutcome {
    Pass,
    Waiting,
    Denied,
    NoApprover,
    Hidden,
    Busy,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct HeldAnswer {
    pub outcome: HeldOutcome,
    /// The request a person decides (`mrq_...`), for `waiting` and `denied`.
    #[schema(required = true)]
    pub request_id: Option<String>,
}

fn answer(outcome: HeldOutcome, request_id: Option<String>) -> Json<HeldAnswer> {
    Json(HeldAnswer {
        outcome,
        request_id,
    })
}

fn sha_ok(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The key two asks for the same call share while one is open.
fn dedupe_key(server: Uuid, agent: Uuid, tool: &str, sha: &str) -> String {
    format!("call:{server}:{agent}:{tool}:{sha}")
}

/// The gateway asks what to do with a call of a tool that waits for a person.
#[utoipa::path(
    post,
    path = "/internal/v1/gateway/mcp-servers/{server_id}/held-calls",
    operation_id = "hold_mcp_call",
    tag = "internal",
    summary = "Ask what to do with a tool call that waits for a person (gateway only)",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
        ("server_id" = Uuid, Path, description = "Server id"),
    ),
    request_body = HeldCall,
    responses(
        (status = 200, description = "OK", body = HeldAnswer),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn held_call(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<HeldCall>,
) -> Result<Json<HeldAnswer>, ApiError> {
    let source = state.project_access();
    if !tool_name_ok(&input.tool) {
        return Err(ApiError::validation("`tool` must be [A-Za-z0-9_.-]{1,128}"));
    }
    if !sha_ok(&input.args_sha256) {
        return Err(ApiError::validation(
            "`args_sha256` must be a lowercase hex SHA-256",
        ));
    }
    let preview = serde_json::Value::Object(input.args_preview);
    let preview_text = preview.to_string();
    if preview
        .as_object()
        .is_some_and(|o| o.len() > MAX_PREVIEW_KEYS)
        || preview_text.len() > MAX_PREVIEW
    {
        return Err(ApiError::validation(format!(
            "`args_preview` names at most {MAX_PREVIEW_KEYS} arguments in at most {MAX_PREVIEW} characters"
        )));
    }
    let org_id = org.org_id;
    let agent_id = input.agent_id;
    let tool_name = input.tool;
    let sha = input.args_sha256;
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let server = load_server(c, server_id, false).await?;
                let caller = caller_of(c, &source, org_id, agent_id).await?;
                let rules = eval_rules(c, &server).await?;
                let approvals = approvals_on(c, org_id).await?;
                let row = sql::query(concat!(
                    "SELECT GREATEST(changed_at, schema_changed_at, hints_changed_at) AS last_changed, ",
                    stored_tool_columns!(),
                    " FROM mcp_server_tools WHERE server_id = $1 AND name = $2"
                ))
                .bind(server_id)
                .bind(&tool_name)
                .fetch_optional(&mut *c)
                .await?;
                let Some(row) = row else {
                    return Ok(answer(HeldOutcome::Hidden, None));
                };
                let tool = stored_tool(&row)?;
                let now = OffsetDateTime::now_utc();
                let changes = server.when_tool_changes.eval()?;
                let verdict = mcp_access::ServerAccess {
                    enabled: server_on(&server),
                    defaults: &server.default_access,
                    rules: &rules,
                    changes: &changes,
                    approvals,
                }
                .verdict(&caller, &tool, now);
                // A pass given for what the tool did before does not cover what it does now.
                let given_since: Option<OffsetDateTime> = if verdict.changed {
                    row.try_get("last_changed")?
                } else {
                    None
                };
                match verdict.decision {
                    // The rules changed since the gateway listed the tool.
                    Decision::Allow { .. } => return Ok(answer(HeldOutcome::Pass, None)),
                    Decision::Hide { .. } => return Ok(answer(HeldOutcome::Hidden, None)),
                    Decision::Approve { .. } => {}
                }
                // A pass a person gave: for this exact call first (it is used up), else for the tool.
                let pass: Option<(uuid::Uuid, String)> = sql::query_as(
                    "SELECT id, approve_scope FROM mcp_requests \
                     WHERE kind = 'call' AND state = 'approved' AND server_id = $1 AND agent_id = $2 \
                       AND tool_names[1] = $3 AND pass_until > now() \
                       AND ((approve_scope = 'call' AND args_sha256 = $4 AND spent_at IS NULL) \
                            OR approve_scope = 'tool') \
                       AND ($5::timestamptz IS NULL OR decided_at >= $5) \
                     ORDER BY approve_scope = 'call' DESC, pass_until DESC LIMIT 1 \
                     FOR UPDATE",
                )
                .bind(server_id)
                .bind(agent_id)
                .bind(&tool_name)
                .bind(&sha)
                .bind(given_since)
                .fetch_optional(&mut *c)
                .await?;
                if let Some((id, scope)) = pass {
                    if scope == "call" {
                        sql::query("UPDATE mcp_requests SET spent_at = now() WHERE id = $1")
                            .bind(id)
                            .execute(&mut *c)
                            .await?;
                    }
                    return Ok(answer(HeldOutcome::Pass, None));
                }
                // An agent identity has nobody to ask for it.
                let Some(person) = caller.person else {
                    return Ok(answer(HeldOutcome::NoApprover, None));
                };
                let key = dedupe_key(server_id, agent_id, &tool_name, &sha);
                // An ask nobody answered in time ends, so the next call asks again.
                expire_due(&mut *c, org_id).await?;
                let open: Option<String> = sql::query_scalar(
                    "SELECT public_id FROM mcp_requests WHERE state = 'open' AND dedupe_key = $1",
                )
                .bind(&key)
                .fetch_optional(&mut *c)
                .await?;
                if let Some(public_id) = open {
                    return Ok(answer(HeldOutcome::Waiting, Some(public_id)));
                }
                let denied: Option<String> = sql::query_scalar(
                    "SELECT public_id FROM mcp_requests WHERE state = 'denied' AND dedupe_key = $1 \
                       AND decided_at > now() - make_interval(mins => $2) \
                     ORDER BY decided_at DESC LIMIT 1",
                )
                .bind(&key)
                .bind(i32::try_from(DENIED_MINUTES).unwrap_or(60))
                .fetch_optional(&mut *c)
                .await?;
                if let Some(public_id) = denied {
                    return Ok(answer(HeldOutcome::Denied, Some(public_id)));
                }
                let open_count: i64 = sql::query_scalar(
                    "SELECT count(*) FROM mcp_requests \
                      WHERE state = 'open' AND kind = 'call' AND agent_id = $1 AND expires_at > now()",
                )
                .bind(agent_id)
                .fetch_one(&mut *c)
                .await?;
                if open_count >= MAX_OPEN_PER_AGENT {
                    return Ok(answer(HeldOutcome::Busy, None));
                }
                // Two gateways holding the same call at once: the unique open key keeps one request.
                let created: Option<(Uuid, String)> = sql::query_as(
                    "INSERT INTO mcp_requests (org_id, kind, requested_by, server_id, subject_kind, agent_id, \
                       tools, tool_names, effect, args_sha256, args_preview, dedupe_key, expires_at) \
                     VALUES ($1, 'call', $2, $3, 'agent', $4, 'named', ARRAY[$5], 'allow', $6, $7::jsonb, $8, \
                       now() + make_interval(hours => $9)) \
                     ON CONFLICT (org_id, dedupe_key) WHERE state = 'open' AND dedupe_key IS NOT NULL DO NOTHING \
                     RETURNING id, public_id",
                )
                .bind(org_id)
                .bind(person)
                .bind(server_id)
                .bind(agent_id)
                .bind(&tool_name)
                .bind(&sha)
                .bind(&preview_text)
                .bind(&key)
                .bind(i32::try_from(OPEN_HOURS).unwrap_or(24))
                .fetch_optional(&mut *c)
                .await?;
                let public_id = match created {
                    Some((id, public_id)) => {
                        let event = audit::mcp_request_changed(
                            ls_audit::kind::MCP_REQUEST_OPENED,
                            ls_audit::Actor::Agent(agent_id),
                            org_id,
                            id,
                            Some(server_id),
                        );
                        audit::append(c, org_id, &event).await?;
                        Some(public_id)
                    }
                    None => sql::query_scalar(
                        "SELECT public_id FROM mcp_requests WHERE state = 'open' AND dedupe_key = $1",
                    )
                    .bind(&key)
                    .fetch_optional(&mut *c)
                    .await?,
                };
                Ok::<_, ApiError>(answer(HeldOutcome::Waiting, public_id))
            })
        })
        .await
}

/// Ends the bound org's held-call requests nobody answered in time, each with `mcp.request_decided` (`expired`), so
/// the person who asked is told and the deciders no longer see it as open. Run before each fan-out pass and before a
/// held call looks for an open request.
pub(crate) async fn expire_due(
    c: &mut sqlx_postgres::PgConnection,
    org_id: Uuid,
) -> Result<u64, sql::Error> {
    let due: Vec<(Uuid, Option<Uuid>)> = sql::query_as(
        "UPDATE mcp_requests SET state = 'expired', decided_at = now() \
          WHERE kind = 'call' AND state = 'open' AND expires_at <= now() \
          RETURNING id, server_id",
    )
    .fetch_all(&mut *c)
    .await?;
    for (id, server_id) in &due {
        let event = audit::mcp_request_decided(
            ls_audit::Actor::Service(ls_audit::service::CONTROL_PLANE),
            org_id,
            *id,
            *server_id,
            "expired",
        );
        audit::append(&mut *c, org_id, &event).await?;
    }
    Ok(due.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_is_known_by_its_server_agent_tool_and_arguments() {
        let s = Uuid::nil();
        let a = Uuid::max();
        let k = dedupe_key(s, a, "send_mail", &"a".repeat(64));
        assert!(k.starts_with("call:00000000-0000-0000-0000-000000000000:ffffffff-"));
        assert!(k.ends_with(&format!(":send_mail:{}", "a".repeat(64))));
        assert!(k.len() <= 600);
    }

    #[test]
    fn only_a_lowercase_sha256_is_taken() {
        assert!(sha_ok(&"0f".repeat(32)));
        assert!(!sha_ok(&"0F".repeat(32)));
        assert!(!sha_ok("abc"));
        assert!(!sha_ok(&"g".repeat(64)));
    }
}
