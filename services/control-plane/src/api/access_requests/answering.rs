//! Deciding, withdrawing, extending and ending a request.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessDecision {
    Approve,
    Deny,
}

/// The answer to a request.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AccessAnswer {
    pub decision: AccessDecision,
    /// How long, in minutes, when that is less than was asked for. For `approve` only.
    #[serde(default)]
    #[schema(minimum = 5, maximum = 43200)]
    pub minutes: Option<i32>,
    /// What whoever asked reads with the answer.
    #[serde(default)]
    #[schema(max_length = 500)]
    pub note: Option<String>,
}

#[utoipa::path(
    post,
    path = "/v1/access-requests/{request_id}/decision",
    operation_id = "decide_access_request",
    tag = "access requests",
    summary = "Approve or deny a request for access",
    description = "By a project's admin (for an MCP server one of its stewards), a workspace owner or admin, or the manager of the user it is for where they may use it themselves outside production, and never by the user it is for; an agent's own user approves it when they have the access themselves. The access starts at once, is for exactly what was asked, and ends after `minutes`, or the time asked for. Approving access to production, or to an MCP server's `destructive` tools, takes a code entered in the last 10 minutes from a user with two-factor authentication on (`403` step-up-required). `409` when it was answered already.",
    params(("request_id" = Uuid, Path, description = "Request id")),
    request_body = AccessAnswer,
    responses(
        (status = 200, description = "The request, answered", body = AccessRequest),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn decide(
    State(state): State<AppState>,
    org: OrgBinding,
    session: Option<HumanSession>,
    ApiPath(request_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<AccessAnswer>,
) -> Result<Json<AccessRequest>, ApiError> {
    let note = note_of(input.note)?;
    let approve = input.decision == AccessDecision::Approve;
    if !approve && input.minutes.is_some() {
        return Err(ApiError::validation("`minutes` is for `approve` only"));
    }
    // Read before the transaction, and answered only where it is asked for.
    let code = match &session {
        Some(s) if approve => fresh_code(&state, s).await,
        Some(_) => Ok(()),
        None if org.dev => Ok(()),
        None => Err(ApiError::forbidden()),
    };
    let access = state.access(org);
    let source = state.project_access();
    let request = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut me = Me::read(c, &access, source.clone()).await?;
                me.check_report(c, request_id).await?;
                let r = load(c, &mut me, request_id, true).await?;
                if !r.state.waits() {
                    return Err(answered());
                }
                if approve {
                    if !r.can_approve {
                        return Err(may_not_approve(&me, &r));
                    }
                    let minutes = input.minutes.unwrap_or(r.longest_minutes);
                    check_minutes(minutes, r.longest_minutes)?;
                    if r.needs_code {
                        code?;
                    }
                    give(c, &org, &me, &r, minutes, &note).await?;
                } else {
                    if !r.can_deny {
                        return Err(ApiError::forbidden());
                    }
                    sql::query(
                        "UPDATE access_requests SET state = 'denied', decided_by = $2, decided_at = now(), \
                           decision_note = $3 WHERE id = $1",
                    )
                    .bind(request_id)
                    .bind(org.user)
                    .bind(&note)
                    .execute(&mut *c)
                    .await?;
                    let event = audit::access_request_decided(
                        org.actor(),
                        org.org_id,
                        &r.facts(),
                        Code::new("denied"),
                        None,
                    );
                    audit::append(c, org.org_id, &event).await?;
                }
                load(c, &mut me, request_id, false).await
            })
        })
        .await?;
    tracing::info!(request_id = %request_id, approved = approve, "access request decided");
    Ok(Json(request))
}

/// Why nobody can say yes to it now, when that is so: there is no such MCP server, or nothing to open on it.
pub(super) fn nothing_to_give(r: &AccessRequest) -> Option<ApiError> {
    let server = r.server.as_ref()?;
    if server.id.is_none() {
        return Some(ApiError::conflict(
            "This workspace has no MCP server with that name, so there is nothing to give access to.",
        ));
    }
    (server.opens == Some(0)).then(|| {
        ApiError::conflict(
            "A yes would open no more tools: they are open already, or a rule keeps them closed, or nobody has \
             reviewed them yet.",
        )
    })
}

fn may_not_approve(me: &Me, r: &AccessRequest) -> ApiError {
    if let Some(why) = nothing_to_give(r) {
        return why;
    }
    if r.can_deny && r.server.is_some() && me.caller.user != r.user_key {
        return mcp_servers::not_for_yourself();
    }
    if me.caller.user.is_none() || me.caller.user != r.user_key {
        return ApiError::forbidden();
    }
    ApiError::new(
        Problem::Forbidden,
        if r.agent_id.is_some() {
            "You do not have this access yourself, so you cannot approve it for your agent. Send the request on."
        } else {
            "Nobody approves their own request."
        },
    )
}

/// Approves the request (locked, and checked to be the caller's to approve) and writes the grants it is for.
pub(super) async fn give(
    c: &mut PgConnection,
    org: &OrgBinding,
    me: &Me,
    r: &AccessRequest,
    minutes: i32,
    note: &str,
) -> Result<(), ApiError> {
    let gone = |what: &str| {
        ApiError::conflict(format!(
            "{what}, so there is nothing to give access to. Deny the request."
        ))
    };
    if still_there(c, r).await?.len() != r.items.len() {
        return Err(gone("One of these secrets was deleted or moved"));
    }
    if let Some(agent) = r.agent_id {
        let owner: Option<Option<Uuid>> =
            sql::query_scalar("SELECT owner_user_id FROM agents WHERE id = $1 FOR SHARE")
                .bind(agent)
                .fetch_optional(&mut *c)
                .await?;
        if owner != Some(r.user_key) {
            return Err(gone("This agent was deleted"));
        }
    }
    let own_agent = r.agent_id.is_some() && org.user.is_some() && org.user == r.user_key;
    let basis = if own_agent {
        Code::new("own_agent")
    } else if me.caller.has(if r.server.is_some() {
        Permission::McpServers
    } else {
        Permission::ProjectsAll
    }) {
        Code::new("owner")
    } else if r.as_manager {
        Code::new("manager")
    } else if r.server.is_some() {
        Code::new("steward")
    } else {
        Code::new("project_admin")
    };
    let ends: OffsetDateTime = sql::query_scalar(
        "UPDATE access_requests SET state = 'approved', decided_by = $2, decided_at = now(), basis = $3, \
           decision_note = $4, ends_at = now() + make_interval(mins => $5) WHERE id = $1 RETURNING ends_at",
    )
    .bind(r.id)
    .bind(org.user)
    .bind(basis.as_str())
    .bind(note)
    .bind(minutes)
    .fetch_one(&mut *c)
    .await?;
    let actor = org.actor();
    let event = audit::access_request_decided(
        actor,
        org.org_id,
        &r.facts(),
        Code::new("approved"),
        Some((basis, ends)),
    );
    audit::append(c, org.org_id, &event).await?;

    if let Some(server) = &r.server {
        let (Some(id), Some(who)) = (server.id, r.asked_for()) else {
            return Err(ApiError::bare(Problem::Internal));
        };
        let by = (r.id, ends);
        return mcp_servers::give_requested(c, org, id, who, server.risk_max, by).await;
    }
    let (project_id, environment_id) =
        r.place().ok_or_else(|| ApiError::bare(Problem::Internal))?;
    let targets: Vec<Option<Uuid>> = if r.items.is_empty() {
        vec![None]
    } else {
        r.items.iter().map(|s| Some(s.id)).collect()
    };
    for secret_id in targets {
        let event = match (r.user_key, r.agent_id) {
            // The user's own, or that of one agent of theirs, beyond what they may use themselves.
            (Some(user), agent) if !own_agent => {
                let grant_id: Uuid = sql::query_scalar(
                    "INSERT INTO access_grants (org_id, project_id, environment_id, secret_id, user_id, agent_id, \
                       request_id, can_write, expires_at, created_by) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id",
                )
                .bind(org.org_id)
                .bind(project_id)
                .bind(environment_id)
                .bind(secret_id)
                .bind(user)
                .bind(agent)
                .bind(r.id)
                .bind(r.can_change)
                .bind(ends)
                .bind(org.user)
                .fetch_one(&mut *c)
                .await?;
                let facts = AccessGrantFacts {
                    grant_id,
                    project_id,
                    environment_id: Some(environment_id),
                    secret_id,
                    user: Some(user),
                    group: None,
                    can_write: r.can_change,
                    expires_at: Some(ends),
                };
                audit::for_one_agent(audit::access_grant_given(actor, &facts), agent)
            }
            // An agent's own grant: for a user's agent it works only while its user has the access.
            (_, Some(agent)) => {
                let grant_id: Uuid = sql::query_scalar(
                    "INSERT INTO agent_grants (public_id, org_id, agent_id, project_id, environment_id, secret_id, mode, \
                       includes_restricted, request_id, expires_at, created_by) \
                     VALUES (new_public_id(CASE WHEN $5::uuid IS NULL THEN 'sgr' ELSE 'grt' END), $1, $2, $3, $4, $5, \
                       'relay', $5::uuid IS NULL, $6, $7, $8) RETURNING id",
                )
                .bind(org.org_id)
                .bind(agent)
                .bind(project_id)
                .bind(environment_id)
                .bind(secret_id)
                .bind(r.id)
                .bind(ends)
                .bind(org.user)
                .fetch_one(&mut *c)
                .await?;
                match secret_id {
                    Some(s) => audit::grant_created(
                        actor,
                        grant_id,
                        agent,
                        s,
                        agent_reach::GrantMode::Relay.audit_code(),
                        Some(ends),
                    ),
                    None => audit::scope_grant_created(
                        actor,
                        grant_id,
                        agent,
                        project_id,
                        Some(environment_id),
                        Some(ends),
                    ),
                }
            }
            // The table keeps a request from being for neither.
            _ => return Err(ApiError::bare(Problem::Internal)),
        };
        audit::append(c, org.org_id, &audit::by_request(event, r.id)).await?;
    }
    Ok(())
}

#[utoipa::path(
    post,
    path = "/v1/access-requests/{request_id}/withdraw",
    operation_id = "withdraw_access_request",
    tag = "access requests",
    summary = "Take back a request that waits",
    description = "For the user it is for, or whose agent asked. `409` when it was answered already.",
    params(("request_id" = Uuid, Path, description = "Request id")),
    responses(
        (status = 200, description = "Taken back", body = AccessRequest),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn withdraw(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(request_id): ApiPath<Uuid>,
) -> Result<Json<AccessRequest>, ApiError> {
    let access = state.access(org);
    let source = state.project_access();
    let request = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut me = Me::read(c, &access, source.clone()).await?;
                let r = load(c, &mut me, request_id, true).await?;
                if !r.state.waits() {
                    return Err(answered());
                }
                if !r.can_withdraw {
                    return Err(ApiError::forbidden());
                }
                sql::query(
                    "UPDATE access_requests SET state = 'withdrawn', decided_at = now() WHERE id = $1",
                )
                .bind(request_id)
                .execute(&mut *c)
                .await?;
                let event = audit::access_request_decided(
                    org.actor(),
                    org.org_id,
                    &r.facts(),
                    Code::new("withdrawn"),
                    None,
                );
                audit::append(c, org.org_id, &event).await?;
                load(c, &mut me, request_id, false).await
            })
        })
        .await?;
    Ok(Json(request))
}

/// More time.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MoreTime {
    /// How long from the yes, in minutes.
    #[schema(minimum = 5, maximum = 43200)]
    pub minutes: i32,
    #[schema(min_length = 1, max_length = 500)]
    pub reason: String,
}

#[utoipa::path(
    post,
    path = "/v1/access-requests/{request_id}/extend",
    operation_id = "extend_access_request",
    tag = "access requests",
    summary = "Ask for more time",
    description = "A new request for the same access, which names this one (`extends_id`) and is answered like any other. The access there is ends on time when nobody answers. `409` when it is over: ask anew.",
    params(("request_id" = Uuid, Path, description = "Request id")),
    request_body = MoreTime,
    responses(
        (status = 201, description = "Asked", body = AccessRequest, headers(("Location" = String, description = "URL of the new resource"))),
        (status = 200, description = "The same request waits already", body = AccessRequest),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn extend(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(request_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<MoreTime>,
) -> Result<Response, ApiError> {
    let access = state.access(org);
    let source = state.project_access();
    let (request, new) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut me = Me::read(c, &access, source.clone()).await?;
                let r = load(c, &mut me, request_id, true).await?;
                if r.state != AccessRequestState::Active {
                    return Err(ApiError::conflict("This access is over. Ask for it again."));
                }
                let user = r
                    .user_key
                    .filter(|_| r.can_extend)
                    .ok_or_else(ApiError::forbidden)?;
                let who = For {
                    actor: org.actor(),
                    user: Some((user, &mut me)),
                    agent: r.agent_id.zip(r.agent_name.clone()),
                };
                let what = match (&r.server, r.place()) {
                    (Some(server), _) => What::Server {
                        named: Named::Id(server.id.ok_or_else(ApiError::not_found)?),
                        risk: server.risk_max,
                    },
                    (None, Some((project_id, environment_id))) => What::Secrets {
                        project_id,
                        environment_id,
                        secrets: r.items.iter().map(|s| s.id).collect(),
                        can_change: r.can_change,
                    },
                    (None, None) => return Err(ApiError::bare(Problem::Internal)),
                };
                let ask = Ask {
                    what,
                    minutes: input.minutes,
                    reason: input.reason,
                    extends: Some(r.id),
                };
                let (id, new) = open(c, source, org.org_id, who, ask).await?;
                Ok::<_, ApiError>((load(c, &mut me, id, false).await?, new))
            })
        })
        .await?;
    Ok(answer(request, new))
}

#[utoipa::path(
    post,
    path = "/v1/access-requests/{request_id}/end",
    operation_id = "end_access_request",
    tag = "access requests",
    summary = "End the access a request gave, before its time",
    description = "By the user who has it or whose agent has it, whoever approved it, and those who may answer a request like it; an agent's also by whoever may stop agents. The gateway follows within 10 seconds. `409` when it is over already.",
    params(("request_id" = Uuid, Path, description = "Request id")),
    responses(
        (status = 200, description = "Ended", body = AccessRequest),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn end(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(request_id): ApiPath<Uuid>,
) -> Result<Json<AccessRequest>, ApiError> {
    let access = state.access(org);
    let source = state.project_access();
    let request = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut me = Me::read(c, &access, source.clone()).await?;
                let r = load(c, &mut me, request_id, true).await?;
                if r.state != AccessRequestState::Active {
                    return Err(ApiError::conflict("This access is over already."));
                }
                if !r.can_end {
                    return Err(ApiError::forbidden());
                }
                sql::query(
                    "UPDATE access_requests SET ended_at = now(), ended_by = $2 WHERE id = $1",
                )
                .bind(request_id)
                .bind(org.user)
                .execute(&mut *c)
                .await?;
                sql::query("DELETE FROM access_grants WHERE request_id = $1")
                    .bind(request_id)
                    .execute(&mut *c)
                    .await?;
                sql::query("DELETE FROM agent_grants WHERE request_id = $1")
                    .bind(request_id)
                    .execute(&mut *c)
                    .await?;
                sql::query("DELETE FROM mcp_access_rules WHERE request_id = $1")
                    .bind(request_id)
                    .execute(&mut *c)
                    .await?;
                let event = audit::access_request_ended(org.actor(), org.org_id, &r.facts());
                audit::append(c, org.org_id, &event).await?;
                load(c, &mut me, request_id, false).await
            })
        })
        .await?;
    tracing::info!(request_id = %request_id, "access ended early");
    Ok(Json(request))
}
