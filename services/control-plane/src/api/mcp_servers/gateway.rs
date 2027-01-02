//! What the gateway reports about a server, and asks for its calls.

use super::*;

/// Records what the gateway saw a server list and reads back each tool's review, in two statements whatever the
/// count. A name listed twice counts once, as first listed, so a later listing never resets its review. A row is
/// written only when something about the tool changed or its `last_seen` is a minute old, so the hot path mostly
/// reads.
pub(super) async fn record_tools(
    c: &mut PgConnection,
    org_id: Uuid,
    server_id: Uuid,
    seen: Vec<SeenTool>,
) -> Result<Vec<mcp_access::StoredTool>, ApiError> {
    let mut names = BTreeSet::new();
    let seen: Vec<SeenTool> = seen
        .into_iter()
        .filter(|t| names.insert(t.name.clone()))
        .collect();
    if seen.is_empty() {
        return Ok(Vec::new());
    }
    let names: Vec<&str> = seen.iter().map(|t| t.name.as_str()).collect();
    let titles: Vec<Option<&str>> = seen.iter().map(|t| t.title.as_deref()).collect();
    let hashes: Vec<Option<&str>> = seen
        .iter()
        .map(|t| t.description_sha256.as_deref())
        .collect();
    let descriptions: Vec<Option<&str>> = seen.iter().map(|t| t.description.as_deref()).collect();
    let read_only: Vec<Option<bool>> = seen.iter().map(|t| t.read_only_hint).collect();
    let destructive: Vec<Option<bool>> = seen.iter().map(|t| t.destructive_hint).collect();
    let schemas: Vec<Option<String>> = seen
        .iter()
        .map(|t| t.input_schema.as_ref().map(serde_json::Value::to_string))
        .collect();
    // Only a schema that differs from the stored one is compared here, so a server that did not change costs one read.
    // The rows stay locked, in the order the write below takes them.
    let differ: Vec<(String, String, String)> = sql::query_as(
        "SELECT t.name, t.input_schema::text, u.schema FROM unnest($2::text[], $3::text[]) \
             WITH ORDINALITY AS u(name, schema, n) \
           JOIN mcp_server_tools t ON t.server_id = $1 AND t.name = u.name \
          WHERE u.schema IS NOT NULL AND t.input_schema IS NOT NULL AND t.input_schema <> u.schema::jsonb \
          ORDER BY u.n FOR UPDATE OF t",
    )
    .bind(server_id)
    .bind(&names)
    .bind(&schemas)
    .fetch_all(&mut *c)
    .await?;
    let mut broken = BTreeSet::new();
    for (name, old, new) in differ {
        if !crate::mcp_schema::breaks(&json(&old)?, &json(&new)?).is_empty() {
            broken.insert(name);
        }
    }
    // The change times are read from the clock while the row is locked, not from the start of the transaction: a review
    // that committed in between did not see the change, and must not come out newer than it.
    let breaks: Vec<bool> = names.iter().map(|n| broken.contains(*n)).collect();
    sql::query(
        "INSERT INTO mcp_server_tools AS t (org_id, server_id, name, title, description_sha256, read_only_hint, \
           destructive_hint, description, input_schema, schema_changed_at) \
         SELECT $1, $2, u.name, u.title, u.hash, u.ro, u.de, u.descr, u.schema::jsonb, \
                CASE WHEN u.breaks THEN clock_timestamp() END \
           FROM unnest($3::text[], $4::text[], $5::text[], $6::boolean[], $7::boolean[], $8::text[], $9::text[], \
                       $10::boolean[]) AS u(name, title, hash, ro, de, descr, schema, breaks) \
         ON CONFLICT (org_id, server_id, name) DO UPDATE SET \
           title = excluded.title, last_seen = now(), \
           description_sha256 = excluded.description_sha256, \
           previous_description = CASE WHEN t.description_sha256 IS DISTINCT FROM excluded.description_sha256 \
                  AND (t.changed_at IS NULL OR t.reviewed_at >= t.changed_at) \
                  THEN t.description ELSE t.previous_description END, \
           description = CASE WHEN excluded.description IS NOT NULL THEN excluded.description \
                  WHEN t.description_sha256 IS NOT DISTINCT FROM excluded.description_sha256 THEN t.description END, \
           changed_at = CASE WHEN t.description_sha256 IS DISTINCT FROM excluded.description_sha256 \
                  THEN clock_timestamp() ELSE t.changed_at END, \
           previous_input_schema = CASE WHEN excluded.schema_changed_at IS NOT NULL \
                  AND (t.schema_changed_at IS NULL OR t.reviewed_at >= t.schema_changed_at) \
                  THEN t.input_schema ELSE t.previous_input_schema END, \
           input_schema = coalesce(excluded.input_schema, t.input_schema), \
           schema_changed_at = coalesce(excluded.schema_changed_at, t.schema_changed_at), \
           (previous_read_only_hint, previous_destructive_hint) = (SELECT \
              CASE WHEN h.first THEN t.read_only_hint ELSE t.previous_read_only_hint END, \
              CASE WHEN h.first THEN t.destructive_hint ELSE t.previous_destructive_hint END \
              FROM (SELECT (t.read_only_hint, t.destructive_hint) \
                             IS DISTINCT FROM (excluded.read_only_hint, excluded.destructive_hint) \
                           AND (t.hints_changed_at IS NULL OR t.reviewed_at >= t.hints_changed_at) AS first) h), \
           hints_changed_at = CASE WHEN (t.read_only_hint, t.destructive_hint) \
                    IS DISTINCT FROM (excluded.read_only_hint, excluded.destructive_hint) \
                  THEN clock_timestamp() ELSE t.hints_changed_at END, \
           read_only_hint = excluded.read_only_hint, destructive_hint = excluded.destructive_hint \
         WHERE t.description_sha256 IS DISTINCT FROM excluded.description_sha256 \
            OR t.title IS DISTINCT FROM excluded.title \
            OR t.read_only_hint IS DISTINCT FROM excluded.read_only_hint \
            OR t.destructive_hint IS DISTINCT FROM excluded.destructive_hint \
            OR (excluded.input_schema IS NOT NULL AND t.input_schema IS DISTINCT FROM excluded.input_schema) \
            OR (excluded.description IS NOT NULL AND t.description IS DISTINCT FROM excluded.description) \
            OR t.last_seen < now() - interval '1 minute'",
    )
    .bind(org_id)
    .bind(server_id)
    .bind(&names)
    .bind(&titles)
    .bind(&hashes)
    .bind(&read_only)
    .bind(&destructive)
    .bind(&descriptions)
    .bind(&schemas)
    .bind(&breaks)
    .execute(&mut *c)
    .await?;
    let rows = sql::query(concat!(
        "SELECT ",
        stored_tool_columns!(),
        " FROM mcp_server_tools WHERE server_id = $1 AND name = ANY($2)"
    ))
    .bind(server_id)
    .bind(&names)
    .fetch_all(&mut *c)
    .await?;
    let mut known = std::collections::BTreeMap::new();
    for r in &rows {
        let tool = stored_tool(r)?;
        known.insert(tool.name.clone(), tool);
    }
    names
        .into_iter()
        .map(|name| {
            known
                .remove(name)
                .ok_or_else(|| ApiError::bare(Kind::Internal))
        })
        .collect()
}

/// A server serves only when it is on and, if it needs a secret, still has one.
pub(super) fn server_on(server: &McpServer) -> bool {
    server.enabled && (server.auth != ServerAuth::SecretHeader || server.secret_id.is_some())
}

/// A tool as the gateway saw it in the server's `tools/list`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SeenTool {
    pub name: String,
    pub title: Option<String>,
    /// SHA-256 of the tool's description, lowercase hex.
    pub description_sha256: Option<String>,
    /// The description itself, at most 2000 characters with no control characters; stored for an admin's review
    /// and replaced each time the gateway lists the tools again.
    #[serde(default)]
    #[schema(max_length = 2000)]
    pub description: Option<String>,
    pub read_only_hint: Option<bool>,
    pub destructive_hint: Option<bool>,
    /// The tool's input schema without its texts (titles, descriptions, examples), or `{"$sha256": "..."}` when that is
    /// too large; at most 20000 bytes. Left out by an older gateway: the stored one is kept.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub input_schema: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DecisionsRequest {
    pub agent_id: Uuid,
    /// Every tool the server listed, at most 500. Leave empty to ask only whether the agent reaches the server.
    pub tools: Vec<SeenTool>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DecisionsAnswer {
    pub reachable: bool,
    pub tools: Vec<ToolAnswer>,
}

/// Keeps that the server works (`ok`): the gateway listed its tools, or an agent's call worked after failures. At most
/// once a minute while nothing changes, and the row is locked only when it changes, so a busy server costs one read.
/// The trigger of migration 0095 ends a disconnect and a run of failures; owners and admins are told when the server
/// works again ([`audit::mcp_server_link_changed`]).
async fn record_link_ok(
    c: &mut PgConnection,
    org_id: Uuid,
    server_id: Uuid,
) -> Result<(), ApiError> {
    let written: Option<(Option<OffsetDateTime>, Option<OffsetDateTime>)> = sql::query_as(
        "UPDATE mcp_servers m SET check_outcome = 'ok', checked_at = now() \
         FROM (SELECT id, disconnected_at FROM mcp_servers WHERE id = $1 \
               AND (check_outcome IS DISTINCT FROM 'ok' OR checked_at IS NULL \
                    OR checked_at < now() - interval '1 minute' \
                    OR link_failures > 0 OR disconnected_at IS NOT NULL) \
               FOR UPDATE) old \
         WHERE m.id = old.id \
         RETURNING old.disconnected_at, m.disconnected_at",
    )
    .bind(server_id)
    .fetch_optional(&mut *c)
    .await?;
    if let Some((before, after)) = written {
        audit::mcp_server_link_changed(
            c,
            ls_audit::Actor::Service(ls_audit::service::GATEWAY),
            org_id,
            server_id,
            before,
            after,
        )
        .await?;
    }
    Ok(())
}

/// Fewest failed calls of a run before the server is disconnected.
pub const LINK_FAILURES: i32 = 3;

/// Shortest run of failures, first to last, before the server is disconnected (seconds).
pub const LINK_SPAN_SECS: i32 = 60;

/// A failure more than this long after the last one starts a new run (seconds).
pub const LINK_GAP_SECS: i32 = 600;

/// Adds the gateway's count of failed and working calls to the server's current run of failures, and disconnects the
/// server when the run shows it cannot be reached: at least [`LINK_FAILURES`] failures over at least
/// [`LINK_SPAN_SECS`], none more than [`LINK_GAP_SECS`] after the one before, and at least half the calls counted.
/// One failure, a burst of seconds, and a server that answers most calls never disconnect it. Owners and admins are
/// told when it disconnects ([`audit::mcp_server_link_changed`]).
async fn record_link_failures(
    c: &mut PgConnection,
    org_id: Uuid,
    server_id: Uuid,
    failures: i32,
    calls: i32,
    reason: &str,
) -> Result<(), ApiError> {
    // The SET expressions read the row as it was: a run that went quiet for longer than the gap starts again.
    let counted = sql::query(
        "UPDATE mcp_servers SET \
           link_failures = CASE WHEN link_failed_at > now() - make_interval(secs => $4) \
                           THEN LEAST(link_failures::bigint + $2, 1000000000) ELSE $2 END, \
           link_calls = CASE WHEN link_failed_at > now() - make_interval(secs => $4) \
                        THEN LEAST(link_calls::bigint + $3, 2000000000) ELSE $3 END, \
           link_failing_since = CASE WHEN link_failed_at > now() - make_interval(secs => $4) \
                                THEN link_failing_since ELSE now() END, \
           link_failed_at = now() \
         WHERE id = $1",
    )
    .bind(server_id)
    .bind(failures)
    .bind(calls)
    .bind(f64::from(LINK_GAP_SECS))
    .execute(&mut *c)
    .await?;
    if counted.rows_affected() == 0 {
        return Ok(());
    }
    let disconnected: Option<OffsetDateTime> = sql::query_scalar(
        "UPDATE mcp_servers SET check_outcome = $2, checked_at = now(), disconnected_at = now() \
         WHERE id = $1 AND disconnected_at IS NULL AND link_failures >= $3 \
           AND link_failing_since <= now() - make_interval(secs => $4) \
           AND link_failures::bigint * 2 >= link_calls \
         RETURNING disconnected_at",
    )
    .bind(server_id)
    .bind(reason)
    .bind(LINK_FAILURES)
    .bind(f64::from(LINK_SPAN_SECS))
    .fetch_optional(&mut *c)
    .await?;
    if let Some(at) = disconnected {
        audit::mcp_server_link_changed(
            c,
            ls_audit::Actor::Service(ls_audit::service::GATEWAY),
            org_id,
            server_id,
            None,
            Some(at),
        )
        .await?;
    }
    Ok(())
}

/// The gateway reports the tools a server listed and gets each one's decision for the agent. A tool seen for the
/// first time is kept unreviewed; one whose description, hints or schema changed (in a way that can refuse old calls)
/// needs a new review, and until then the server's `when_tool_changes` says whose calls wait.
#[utoipa::path(
    post,
    path = "/internal/v1/gateway/mcp-servers/{server_id}/decisions",
    operation_id = "decide_mcp_tools",
    tag = "internal",
    summary = "Decide an agent's access to a server's tools (gateway only)",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
        ("server_id" = Uuid, Path, description = "Server id"),
    ),
    request_body = DecisionsRequest,
    responses(
        (status = 200, description = "OK", body = DecisionsAnswer),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn decisions(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<DecisionsRequest>,
) -> Result<Json<DecisionsAnswer>, ApiError> {
    let source = state.project_access();
    if input.tools.len() > MAX_TOOLS {
        return Err(ApiError::validation(format!(
            "`tools` holds at most {MAX_TOOLS} tools"
        )));
    }
    for t in &input.tools {
        if !seen_tool_ok(t) {
            return Err(ApiError::validation(
                "each tool needs a name of [A-Za-z0-9_.-]{1,128}, a title of at most 200 characters, a \
                 lowercase hex SHA-256, a description of at most 2000 characters with no control characters and an \
                 input schema that is an object of at most 20000 bytes",
            ));
        }
    }
    let org_id = org.org_id;
    let out = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let server = load_server(c, server_id, false).await?;
                let caller = caller_of(c, &source, org_id, input.agent_id).await?;
                let rules = eval_rules(c, &server).await?;
                let enabled = server_on(&server);
                let approvals = approvals_on(c, org_id).await?;
                let now = OffsetDateTime::now_utc();
                let listed = !input.tools.is_empty();
                let tools = record_tools(c, org_id, server_id, input.tools).await?;
                if listed {
                    // The server answered the gateway with its tools: it works.
                    record_link_ok(c, org_id, server_id).await?;
                }
                let changes = server.when_tool_changes.eval()?;
                let decides = mcp_access::ServerAccess {
                    enabled,
                    defaults: &server.default_access,
                    rules: &rules,
                    changes: &changes,
                    approvals,
                };
                let answers = tools
                    .into_iter()
                    .map(|tool| {
                        let v = decides.verdict(&caller, &tool, now);
                        answer(tool.name, v)
                    })
                    .collect();
                Ok::<_, ApiError>(DecisionsAnswer {
                    reachable: mcp_access::reachable_with(
                        &caller,
                        enabled,
                        &server.default_access,
                        &rules,
                        now,
                    ),
                    tools: answers,
                })
            })
        })
        .await?;
    Ok(Json(out))
}

/// Why an agent could not reach a server: the gateway's reasons that say the server cannot be reached, never one
/// tool's error, a refused credential or a status below 499.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LinkFailure {
    /// The host did not resolve, or the connection failed or broke.
    UpstreamUnreachable,
    /// The server took longer than the gateway waits.
    UpstreamTimeout,
    /// The server, or the proxy in front of it, answered HTTP 499 or above.
    UpstreamUnavailable,
    /// The server refused the credential Locksmith holds for it (HTTP 401 or 403): the server's own sign-in ended at
    /// its vendor (an expired or revoked token), which no agent sign-in fixes.
    UpstreamUnauthorized,
    /// The server wants an OAuth sign-in instead of the credential Locksmith holds for it.
    UpstreamOauthRequired,
}

impl LinkFailure {
    fn slug(self) -> &'static str {
        match self {
            Self::UpstreamUnreachable => "upstream_unreachable",
            Self::UpstreamTimeout => "upstream_timeout",
            Self::UpstreamUnavailable => "upstream_unavailable",
            Self::UpstreamUnauthorized => "upstream_unauthorized",
            Self::UpstreamOauthRequired => "upstream_oauth_required",
        }
    }
}

/// Most calls one report counts.
const MAX_REPORTED_CALLS: u32 = 1_000_000;

/// What the gateway counted of agents' calls to a server since its last report.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkReport {
    /// The last agent whose call was counted.
    pub agent_id: Uuid,
    /// Calls that could not reach the server.
    pub failures: u32,
    /// Calls that worked.
    pub successes: u32,
    /// Why the last failed call failed; required when `failures` is above 0.
    #[serde(default)]
    pub reason: Option<LinkFailure>,
}

/// The gateway reports how agents' calls to a server went while it fails: the calls that could not reach it and the
/// calls that worked, at most once every 30 seconds per gateway, and one last report with no failure when it works
/// again. The control plane counts a run of failures and disconnects the server, telling owners and admins at most
/// once every six hours, only when at least 3 calls failed over at least a minute, with no gap of 10 minutes, and
/// they were at least half the calls. A report with no failure ends the run and a disconnect. A report for an agent
/// without access to the server, or for a server that is off, changes nothing.
#[utoipa::path(
    post,
    path = "/internal/v1/gateway/mcp-servers/{server_id}/link-reports",
    operation_id = "report_mcp_link",
    tag = "internal",
    summary = "Report how agents' calls to a server went (gateway only)",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
        ("server_id" = Uuid, Path, description = "Server id"),
    ),
    request_body = LinkReport,
    responses(
        (status = 204, description = "Recorded, or nothing to record"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn link_report(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<LinkReport>,
) -> Result<StatusCode, ApiError> {
    let source = state.project_access();
    let calls = input.failures.saturating_add(input.successes);
    if calls == 0 || calls > MAX_REPORTED_CALLS {
        return Err(ApiError::validation(format!(
            "a report counts between 1 and {MAX_REPORTED_CALLS} calls"
        )));
    }
    let reason = match (input.failures, input.reason) {
        (0, None) => None,
        (0, Some(_)) => {
            return Err(ApiError::validation(
                "`reason` is only for a report with failures",
            ));
        }
        (_, None) => {
            return Err(ApiError::validation(
                "a report with failures needs its `reason`",
            ));
        }
        (_, Some(r)) => Some(r),
    };
    let org_id = org.org_id;
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let server = load_server(c, server_id, false).await?;
                let enabled = server_on(&server);
                if !enabled {
                    return Ok::<_, ApiError>(());
                }
                let caller = caller_of(c, &source, org_id, input.agent_id).await?;
                let rules = eval_rules(c, &server).await?;
                let now = OffsetDateTime::now_utc();
                if !mcp_access::reachable_with(
                    &caller,
                    enabled,
                    &server.default_access,
                    &rules,
                    now,
                ) {
                    return Ok(());
                }
                match reason {
                    None => record_link_ok(c, org_id, server_id).await,
                    Some(reason) => {
                        // Both fit: `calls` is at most MAX_REPORTED_CALLS.
                        let failures = i32::try_from(input.failures).unwrap_or(i32::MAX);
                        let calls = i32::try_from(calls).unwrap_or(i32::MAX);
                        record_link_failures(c, org_id, server_id, failures, calls, reason.slug())
                            .await
                    }
                }
            })
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// How long after it was written the gateway may read a check: it reads it at once.
const CHECK_WINDOW_SECS: i64 = 60;

/// The MCP server an owner or admin is connecting, for the gateway to try before it is saved. Ids, the address and
/// the header shape only: never the secret.
#[derive(Debug, Serialize, ToSchema)]
pub struct McpServerCheck {
    pub check_id: Uuid,
    pub url: String,
    #[schema(required = true)]
    pub secret_id: Option<Uuid>,
    #[schema(required = true)]
    pub version: Option<u32>,
    #[schema(required = true)]
    pub header: Option<String>,
    /// Holds `{secret}` once; never the secret.
    #[schema(required = true)]
    pub template: Option<String>,
    /// For a server whose users sign in with OAuth: the sign-in to try it with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oauth: Option<mcp_oauth::McpAccountSignIn>,
}

#[utoipa::path(
    get,
    path = "/internal/v1/mcp-checks/{check_id}",
    operation_id = "get_mcp_server_check",
    tag = "internal",
    summary = "An MCP server about to be connected, for the gateway to try first (gateway only)",
    params(
        ("check_id" = Uuid, Path, description = "Check id"),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    responses(
        (status = 200, description = "The address and credential shape to try", body = McpServerCheck),
        (status = 404, description = "No such check waiting in this org"),
    ),
    security(("service_token" = []))
)]
pub async fn check_spec(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(check_id): ApiPath<Uuid>,
) -> Result<Json<McpServerCheck>, ApiError> {
    let org_id = org.org_id;
    let spec = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                // Served once: the read marks the check running, so a second read (or a replay of the gateway's
                // call) finds nothing.
                let row = sql::query(
                    "UPDATE mcp_server_checks SET outcome = 'running' \
                     WHERE id = $1 AND org_id = $2 AND outcome IS NULL \
                       AND created_at > now() - make_interval(secs => $3) \
                     RETURNING url, auth, secret_id, header, template, oauth_credential_id, oauth_account_id, \
                       COALESCE(secret_version, (SELECT max(v.version) FROM secret_versions v \
                         WHERE v.org_id = mcp_server_checks.org_id \
                           AND v.secret_id = mcp_server_checks.secret_id)) AS secret_version",
                )
                .bind(check_id)
                .bind(org_id)
                .bind(CHECK_WINDOW_SECS as f64)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let auth: String = row.try_get("auth")?;
                let secret_id: Option<Uuid> = row.try_get("secret_id")?;
                // A secret deleted since the check was written: nothing to try.
                if auth == ServerAuth::SecretHeader.as_str() && secret_id.is_none() {
                    return Err(ApiError::not_found());
                }
                let version: Option<i32> = row.try_get("secret_version")?;
                Ok::<_, ApiError>(McpServerCheck {
                    check_id,
                    url: row.try_get("url")?,
                    secret_id,
                    version: version.and_then(|v| u32::try_from(v).ok()),
                    header: row.try_get("header")?,
                    template: row.try_get("template")?,
                    oauth: match row.try_get::<Option<Uuid>, _>("oauth_credential_id")? {
                        Some(id) => Some(
                            mcp_oauth::check_sign_in(c, id, row.try_get("oauth_account_id")?).await?,
                        ),
                        None => None,
                    },
                })
            })
        })
        .await?;
    tracing::info!(check_id = %check_id, "mcp server check served");
    Ok(Json(spec))
}

/// The gateway's document entry for each server that serves: what to connect to and which secret to send.
pub(crate) async fn upstreams(c: &mut PgConnection) -> Result<Vec<serde_json::Value>, ApiError> {
    let rows = sql::query(concat!(
        "SELECT ",
        server_columns!(),
        ", COALESCE(secret_version, (SELECT max(v.version) FROM secret_versions v \
             WHERE v.org_id = mcp_servers.org_id AND v.secret_id = mcp_servers.secret_id)) AS sent_version \
         FROM mcp_servers WHERE enabled ORDER BY slug LIMIT $1"
    ))
    .bind(MAX_SERVERS)
    .fetch_all(c)
    .await?;
    let mut out = Vec::new();
    for r in &rows {
        let s = server_from_row(r)?;
        if !server_on(&s) {
            continue;
        }
        let version: Option<i32> = r.try_get("sent_version")?;
        let mut entry = serde_json::json!({
            "name": s.slug,
            "server_id": s.id,
            "url": s.url,
            "require_secret_grant": s.require_secret_grant,
        });
        if let (Some(fields), Some(secret_id)) = (entry.as_object_mut(), s.secret_id) {
            fields.insert("secret_id".into(), secret_id.to_string().into());
            fields.insert("version".into(), version.unwrap_or(1).into());
            fields.insert("header".into(), s.header.unwrap_or_default().into());
            fields.insert("template".into(), s.template.unwrap_or_default().into());
        }
        if let Some(fields) = entry.as_object_mut() {
            // Left out for every other server: a gateway of an older version refuses a field it does not know.
            if s.auth == ServerAuth::Oauth {
                fields.insert("oauth".into(), true.into());
            }
            fields.insert(
                "user_input".into(),
                serde_json::json!({
                    "forms": s.user_input.forms,
                    "links": s.user_input.links,
                    "link_domains": s.user_input.link_domains,
                    "dynamic_skills": s.user_input.dynamic_skills,
                }),
            );
        }
        out.push(entry);
    }
    Ok(out)
}
