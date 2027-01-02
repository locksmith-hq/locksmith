//! Calls the gateway holds: asking for one, and how it stands.

use super::*;

/// The parts of a preview the `request_body` column holds while the approval is open.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Kept {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) query: Option<CallQuery>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) headers: Vec<CallHeader>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(super) headers_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) body: Option<CallBody>,
}

impl Kept {
    /// Takes them out of `preview`; `None` when it has none.
    fn take_from(preview: &mut CallPreview) -> Option<Self> {
        let kept = Self {
            query: preview.query.take(),
            headers: std::mem::take(&mut preview.headers),
            headers_truncated: std::mem::take(&mut preview.headers_truncated),
            body: preview.body.take(),
        };
        (kept.query.is_some()
            || !kept.headers.is_empty()
            || kept.headers_truncated
            || kept.body.is_some())
        .then_some(kept)
    }

    /// Reads the column. Before the query and headers were kept it held the body alone.
    pub(super) fn read(column: &str) -> Self {
        serde_json::from_str(column).unwrap_or_else(|_| Self {
            body: serde_json::from_str(column).ok(),
            ..Self::default()
        })
    }
}

/// A relay call a limits rule holds for a person's yes. Never the call itself: its hash, and a preview.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HeldRelay {
    pub agent_id: Uuid,
    /// The verified token's `jti`, to name the session; absent for a short-lived credential.
    #[serde(default)]
    pub token_jti: Option<Uuid>,
    /// The agent's own id of the conversation, when the call said it.
    #[serde(default)]
    #[schema(max_length = 200)]
    pub conversation: Option<String>,
    /// The agent's id of the call, when the call said that alone.
    #[serde(default)]
    #[schema(max_length = 200)]
    pub call_id: Option<String>,
    pub secret_id: Uuid,
    /// SHA-256 of the holding rule as the gateway read it (its JSON), lowercase hex.
    pub rule_sha256: String,
    /// SHA-256 of the call: method, URL, the headers an approval covers and body. Lowercase hex.
    pub payload_sha256: String,
    /// SHA-256 of the call's method, origin and path, lowercase hex: what an approval for a while covers. Without it the
    /// call can be approved once only.
    #[serde(default)]
    pub target_sha256: Option<String>,
    /// The agent's idempotency key; the payload's hash and the key's id when it sent none, so the same call made
    /// with another key is another approval.
    #[serde(default)]
    #[schema(max_length = 128)]
    pub operation_id: Option<String>,
    pub preview: CallPreview,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HeldRelayOutcome {
    Pass,
    Waiting,
    Denied,
    Busy,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct HeldRelayAnswer {
    pub outcome: HeldRelayOutcome,
    /// The approval a person decides (`apv_...`), for `waiting` and `denied`; for `pass`, the one that lets the call
    /// through, for the audit log. A pass of this exact call was set aside: the gateway gives it back if the call
    /// fails before it is sent.
    #[schema(required = true)]
    pub approval_id: Option<String>,
}

pub(super) fn answer(
    outcome: HeldRelayOutcome,
    approval_id: Option<String>,
) -> Json<HeldRelayAnswer> {
    Json(HeldRelayAnswer {
        outcome,
        approval_id,
    })
}

pub(super) fn sha_ok(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn operation_ok(s: &str) -> bool {
    (1..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
}

#[utoipa::path(
    post,
    path = "/internal/v1/gateway/relay-approvals",
    operation_id = "hold_relay_call",
    tag = "internal",
    summary = "Ask what to do with a relay call that waits for a person (gateway only)",
    description = "A limits rule with `approve` matched the call. `pass` when a person approved this exact call (the pass is set aside, and given back with `release` if the call fails before it is sent) or, for a while, calls to its method, host and path that the same rule holds, `waiting` with the approval to decide (the first held call opens it; the people who decide are told), `denied` when a person denied this call in the last hour, `busy` when the agent has 20 approvals open. Hashes and a preview only: the query, headers and body come with their credentials cut out, and are kept until the approval is decided.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
    ),
    request_body = HeldRelay,
    responses(
        (status = 200, description = "OK", body = HeldRelayAnswer),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn held_relay(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<HeldRelay>,
) -> Result<Json<HeldRelayAnswer>, ApiError> {
    if !sha_ok(&input.rule_sha256)
        || !sha_ok(&input.payload_sha256)
        || !input.target_sha256.as_deref().is_none_or(sha_ok)
    {
        return Err(ApiError::validation(
            "`rule_sha256`, `payload_sha256` and `target_sha256` must be lowercase hex SHA-256",
        ));
    }
    input.preview.check()?;
    let operation = input
        .operation_id
        .clone()
        .unwrap_or_else(|| format!("{}:{}", input.payload_sha256, input.secret_id));
    if !operation_ok(&operation) {
        return Err(ApiError::validation(
            "`operation_id` is 1 to 128 visible characters",
        ));
    }
    let org_id = org.org_id;
    let invalid = |_| ApiError::validation("invalid `preview`");
    let mut preview = input.preview.clone();
    // What the call says goes to its own column, which the database empties when the approval is decided.
    let kept = Kept::take_from(&mut preview)
        .map(|k| serde_json::to_string(&k))
        .transpose()
        .map_err(invalid)?;
    let preview = serde_json::to_string(&preview).map_err(invalid)?;
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let agent = input.agent_id;
                // A pass a person gave: for this exact call first (it is used up), else for calls like it.
                let pass: Option<(Uuid, String, String)> = sql::query_as(
                    "SELECT id, approve_scope, public_id FROM agent_approvals \
                     WHERE state = 'approved' AND agent_id = $1 AND secret_id = $2 AND pass_until > now() \
                       AND ((approve_scope = 'call' AND payload_sha256 = $3 AND spent_at IS NULL) \
                            OR (approve_scope = 'rule' AND rule_sha256 = $4 AND target_sha256 = $5)) \
                     ORDER BY approve_scope = 'call' DESC, pass_until DESC LIMIT 1 \
                     FOR UPDATE",
                )
                .bind(agent)
                .bind(input.secret_id)
                .bind(&input.payload_sha256)
                .bind(&input.rule_sha256)
                .bind(&input.target_sha256)
                .fetch_optional(&mut *c)
                .await?;
                if let Some((id, scope, public_id)) = pass {
                    if scope == "call" {
                        sql::query("UPDATE agent_approvals SET spent_at = now() WHERE id = $1")
                            .bind(id)
                            .execute(&mut *c)
                            .await?;
                    }
                    return Ok(answer(HeldRelayOutcome::Pass, Some(public_id)));
                }
                // An ask nobody answered in time ends, so the next call asks again.
                expire_due(&mut *c, org_id).await?;
                let open: Option<String> = sql::query_scalar(
                    "SELECT public_id FROM agent_approvals \
                     WHERE state = 'open' AND agent_id = $1 AND operation_id = $2 AND secret_id = $3",
                )
                .bind(agent)
                .bind(&operation)
                .bind(input.secret_id)
                .fetch_optional(&mut *c)
                .await?;
                if let Some(id) = open {
                    return Ok(answer(HeldRelayOutcome::Waiting, Some(id)));
                }
                let denied: Option<String> = sql::query_scalar(
                    "SELECT public_id FROM agent_approvals \
                     WHERE state = 'denied' AND agent_id = $1 AND payload_sha256 = $2 AND secret_id = $4 \
                       AND decided_at > now() - make_interval(mins => $3) \
                     ORDER BY decided_at DESC LIMIT 1",
                )
                .bind(agent)
                .bind(&input.payload_sha256)
                .bind(DENIED_MINUTES)
                .bind(input.secret_id)
                .fetch_optional(&mut *c)
                .await?;
                if let Some(id) = denied {
                    return Ok(answer(HeldRelayOutcome::Denied, Some(id)));
                }
                let open_count: i64 = sql::query_scalar(
                    "SELECT count(*) FROM agent_approvals WHERE state = 'open' AND agent_id = $1",
                )
                .bind(agent)
                .fetch_one(&mut *c)
                .await?;
                if open_count >= MAX_OPEN_PER_AGENT {
                    return Ok(answer(HeldRelayOutcome::Busy, None));
                }
                let said = Said::of(input.token_jti, &input.conversation, &input.call_id);
                let session = session_of(c, org_id, agent, said).await?;
                // Two gateways holding the same call at once: the unique open key keeps one approval. An agent or
                // key of another org (or none) inserts nothing.
                let created: Option<(Uuid, String)> = sql::query_as(
                    "INSERT INTO agent_approvals (org_id, agent_id, session_id, requested_by, secret_id, \
                       operation_id, payload_sha256, rule_sha256, preview, expires_at, request_body, \
                       target_sha256, kind) \
                     SELECT $1, a.id, \
                       $3, a.owner_user_id, k.id, $5, $6, $7, $8::jsonb, now() + make_interval(hours => $9), $10::jsonb, $11, $12 \
                     FROM agents a JOIN secrets k ON k.org_id = a.org_id AND k.id = $4 \
                     WHERE a.id = $2 \
                     ON CONFLICT (org_id, agent_id, operation_id) WHERE state = 'open' DO NOTHING \
                     RETURNING id, public_id",
                )
                .bind(org_id)
                .bind(agent)
                .bind(session.map(|(id, _)| id))
                .bind(input.secret_id)
                .bind(&operation)
                .bind(&input.payload_sha256)
                .bind(&input.rule_sha256)
                .bind(&preview)
                .bind(OPEN_HOURS)
                .bind(&kept)
                .bind(&input.target_sha256)
                .bind(input.preview.kind().as_str())
                .fetch_optional(&mut *c)
                .await?;
                let id = match created {
                    Some((id, public_id)) => {
                        let event =
                            audit::agent_approval_requested(agent, id, Some(input.secret_id));
                        audit::append(c, org_id, &event).await?;
                        Some(public_id)
                    }
                    None => sql::query_scalar(
                        "SELECT public_id FROM agent_approvals \
                         WHERE state = 'open' AND agent_id = $1 AND operation_id = $2 AND secret_id = $3",
                    )
                    .bind(agent)
                    .bind(&operation)
                    .bind(input.secret_id)
                    .fetch_optional(&mut *c)
                    .await?,
                };
                match id {
                    Some(id) => Ok::<_, ApiError>(answer(HeldRelayOutcome::Waiting, Some(id))),
                    None => Err(ApiError::not_found()),
                }
            })
        })
        .await
}

/// A one-call pass the gateway set aside and didn't use.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReleasePass {
    pub agent_id: Uuid,
    /// The approval `pass` named (`apv_...`).
    pub approval_id: String,
}

#[utoipa::path(
    post,
    path = "/internal/v1/gateway/relay-approvals/release",
    operation_id = "release_relay_pass",
    tag = "internal",
    summary = "Give back a one-call pass the call didn't use (gateway only)",
    description = "The held call failed before the gateway sent it (its binding or origin refused it, or the key couldn't be decrypted): the approval of that exact call lets it through once more, until the pass ends. Nothing for an approval of a rule, an unknown approval or a pass that has ended. `204` either way.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
    ),
    request_body = ReleasePass,
    responses(
        (status = 204, description = "Given back, or nothing to give back"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn release_relay_pass(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<ReleasePass>,
) -> Result<axum::http::StatusCode, ApiError> {
    state
        .db()
        .with_org(org.org_id, move |c| {
            Box::pin(async move {
                sql::query(
                    "UPDATE agent_approvals SET spent_at = NULL \
                     WHERE public_id = $1 AND agent_id = $2 AND state = 'approved' \
                       AND approve_scope = 'call' AND spent_at IS NOT NULL AND pass_until > now()",
                )
                .bind(&input.approval_id)
                .bind(input.agent_id)
                .execute(&mut *c)
                .await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// An agent's question about its own approval.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RelayApprovalQuestion {
    pub agent_id: Uuid,
    /// The approval `waiting` or `denied` named (`apv_...`), or the agent's request for access (`acr_...`).
    pub approval_id: String,
}

/// How an approval stands for the agent that asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RelayApprovalState {
    /// Nobody has decided yet.
    Waiting,
    /// The same call goes through now, or the access works.
    Approved,
    Denied,
    /// It lets nothing through: nobody answered in time, or its pass was used or has ended.
    Expired,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RelayApprovalStatus {
    pub state: RelayApprovalState,
    /// The slug of the MCP server that an approved request for access opened, while the access lasts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_server: Option<String>,
}

#[utoipa::path(
    post,
    path = "/internal/v1/gateway/relay-approvals/status",
    operation_id = "read_relay_approval",
    tag = "internal",
    summary = "How an agent's approval stands (gateway only)",
    description = "For the agent that asked: `404` for another agent's approval, as for one that does not exist. Says nothing of who decided or why.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
    ),
    request_body = RelayApprovalQuestion,
    responses(
        (status = 200, description = "OK", body = RelayApprovalStatus),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn relay_approval_status(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<RelayApprovalQuestion>,
) -> Result<Json<RelayApprovalStatus>, ApiError> {
    if input.approval_id.starts_with("acr_") {
        let stands = state
            .db()
            .with_org(org.org_id, move |c| {
                Box::pin(async move {
                    access_requests::stands(c, input.agent_id, &input.approval_id)
                        .await
                        .map_err(ApiError::from)
                })
            })
            .await?;
        let (asked, server) = stands.ok_or_else(ApiError::not_found)?;
        let state = match asked {
            Asked::Draft | Asked::Open => RelayApprovalState::Waiting,
            Asked::Active => RelayApprovalState::Approved,
            Asked::Denied => RelayApprovalState::Denied,
            Asked::Ended | Asked::Withdrawn | Asked::Expired => RelayApprovalState::Expired,
        };
        return Ok(Json(RelayApprovalStatus {
            state,
            mcp_server: server.filter(|_| asked == Asked::Active),
        }));
    }
    let found: Option<(String, bool)> = state
        .db()
        .with_org(org.org_id, move |c| {
            Box::pin(async move {
                sql::query_as(
                    "SELECT state, CASE WHEN state = 'open' THEN expires_at > now() \
                       ELSE coalesce(pass_until > now(), false) \
                         AND (approve_scope = 'rule' OR spent_at IS NULL) END \
                     FROM agent_approvals WHERE public_id = $1 AND agent_id = $2",
                )
                .bind(&input.approval_id)
                .bind(input.agent_id)
                .fetch_optional(&mut *c)
                .await
                .map_err(ApiError::from)
            })
        })
        .await?;
    let (stored, live) = found.ok_or_else(ApiError::not_found)?;
    let state = match (ApprovalState::parse(&stored)?, live) {
        (ApprovalState::Open, true) => RelayApprovalState::Waiting,
        (ApprovalState::Approved, true) => RelayApprovalState::Approved,
        (ApprovalState::Denied, _) => RelayApprovalState::Denied,
        _ => RelayApprovalState::Expired,
    };
    Ok(Json(RelayApprovalStatus {
        state,
        mcp_server: None,
    }))
}

/// Ends the bound org's approvals nobody answered in time, each with `agent.approval_decided` (`expired`), so the
/// person who asked is told. Run before each fan-out pass, before a held call looks for an open approval and before a
/// list.
pub(crate) async fn expire_due(c: &mut PgConnection, _org_id: Uuid) -> Result<u64, sql::Error> {
    let due: Vec<(Uuid, Uuid, Uuid)> = sql::query_as(
        "UPDATE agent_approvals SET state = 'expired', decided_at = now() \
          WHERE state = 'open' AND expires_at <= now() \
          RETURNING id, agent_id, org_id",
    )
    .fetch_all(&mut *c)
    .await?;
    for (id, agent, org) in &due {
        let event = audit::agent_approval_decided(
            ls_audit::Actor::Service(ls_audit::service::CONTROL_PLANE),
            *agent,
            *id,
            "expired",
        );
        audit::append(&mut *c, *org, &event).await?;
    }
    Ok(due.len() as u64)
}
