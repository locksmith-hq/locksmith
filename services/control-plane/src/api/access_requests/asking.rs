//! Asking for access: a person in the console, and an agent.

use super::*;

/// What a user asks for: secrets (`project_id` and `environment_id`) or an MCP server (`server_id` and `risk_max`).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewAccessRequest {
    #[serde(default)]
    pub project_id: Option<Uuid>,
    #[serde(default)]
    pub environment_id: Option<Uuid>,
    /// An MCP server, for your agents.
    #[serde(default)]
    pub server_id: Option<Uuid>,
    /// With `server_id`: every reviewed tool up to this risk.
    #[serde(default)]
    pub risk_max: Option<RuleRisk>,
    /// Up to 10 secrets of the environment. Omit for all of it, new secrets included.
    #[serde(default)]
    #[schema(max_items = 10)]
    pub secret_ids: Vec<Uuid>,
    /// Also write new versions (default: use them, and let your agents use them).
    #[serde(default)]
    pub can_change: bool,
    /// How long, in minutes: 5 to 1440 in production and for `destructive`, to 43200 (30 days) elsewhere.
    #[schema(minimum = 5, maximum = 43200)]
    pub minutes: i32,
    /// Why, for whoever answers.
    #[schema(min_length = 1, max_length = 500)]
    pub reason: String,
}

#[utoipa::path(
    post,
    path = "/v1/access-requests",
    operation_id = "create_access_request",
    tag = "access requests",
    summary = "Ask for access to secrets, a whole environment or an MCP server, for a while",
    description = "For the caller, and so for the agents that follow them. The project's admins (for an MCP server its stewards) and the workspace's owners and admins may answer. Where the workspace knows who the caller's manager is and they may use it themselves (never production, a restricted secret or `destructive`), the manager may too and is asked first, the others after four hours; otherwise everyone who may answer is asked at once. A request for an MCP server that would open no more tools is refused (`409`). Asking again for what already waits answers the same request (`200`). `404` for a secret or environment the caller does not see, `409` when they have the access already or were denied it in the last hour, `429` with 20 requests waiting.",
    request_body = NewAccessRequest,
    responses(
        (status = 201, description = "Asked", body = AccessRequest, headers(("Location" = String, description = "URL of the new resource"))),
        (status = 200, description = "The same request waits already", body = AccessRequest),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn ask(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewAccessRequest>,
) -> Result<Response, ApiError> {
    let user = org.user.ok_or_else(ApiError::forbidden)?;
    let what = match (
        input.project_id.zip(input.environment_id),
        input.server_id.zip(input.risk_max),
    ) {
        (Some((project_id, environment_id)), None)
            if input.server_id.is_none() && input.risk_max.is_none() =>
        {
            What::Secrets {
                project_id,
                environment_id,
                secrets: input.secret_ids,
                can_change: input.can_change,
            }
        }
        (None, Some((id, risk)))
            if input.project_id.is_none()
                && input.environment_id.is_none()
                && input.secret_ids.is_empty()
                && !input.can_change =>
        {
            What::Server {
                named: Named::Id(id),
                risk,
            }
        }
        _ => {
            return Err(ApiError::validation(
                "give `project_id` and `environment_id`, or `server_id` and `risk_max`",
            ));
        }
    };
    let access = state.access(org);
    let source = state.project_access();
    let (request, new) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut me = Me::read(c, &access, source.clone()).await?;
                let who = For {
                    actor: org.actor(),
                    user: Some((user, &mut me)),
                    agent: None,
                };
                let ask = Ask {
                    what,
                    minutes: input.minutes,
                    reason: input.reason,
                    extends: None,
                };
                let (id, new) = open(c, source, org.org_id, who, ask).await?;
                Ok::<_, ApiError>((load(c, &mut me, id, false).await?, new))
            })
        })
        .await?;
    Ok(answer(request, new))
}

pub(super) fn answer(request: AccessRequest, new: bool) -> Response {
    if new {
        tracing::info!(request_id = %request.id, "access request opened");
        created(format!("/v1/access-requests/{}", request.id), request)
    } else {
        (StatusCode::OK, Json(request)).into_response()
    }
}

/// What an agent asks for: secrets of one environment, or all of it, where an id is enough by itself and a name needs
/// `project` and `environment`; or an MCP server by its name, with `risk_max`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentAccessRequest {
    pub agent_id: Uuid,
    /// Secrets of one environment, by id (`sec_...`). At most 10, with those of `secret_names`.
    #[serde(default)]
    pub secret_ids: Vec<String>,
    /// Secrets by their names in `project` and `environment`.
    #[serde(default)]
    pub secret_names: Vec<String>,
    /// Every secret of this environment (`env_...`), when no secret is given.
    #[serde(default)]
    pub environment_id: Option<String>,
    /// The project's name.
    #[serde(default)]
    pub project: Option<String>,
    /// The environment's name.
    #[serde(default)]
    pub environment: Option<String>,
    /// An MCP server, by its name or its slug. The answer is the same when the workspace has none like it.
    #[serde(default)]
    pub mcp_server: Option<String>,
    /// With `mcp_server`: every reviewed tool up to this risk.
    #[serde(default)]
    pub risk_max: Option<RuleRisk>,
    pub minutes: i32,
    pub reason: String,
}

/// The project and environment with these names. An agent that acts for no user names only projects where it was given
/// something: nobody's view says what else it may know of.
async fn place_named(
    c: &mut PgConnection,
    agent: Uuid,
    of_a_user: bool,
    project: &str,
    environment: &str,
) -> Result<Option<(Uuid, Uuid)>, sql::Error> {
    sql::query_as(
        "SELECT p.id, e.id FROM projects p JOIN environments e ON e.org_id = p.org_id AND e.project_id = p.id \
         WHERE p.name = $1 AND e.name = $2 \
           AND ($3 OR EXISTS (SELECT 1 FROM agent_grants g WHERE g.agent_id = $4 AND g.project_id = p.id \
                              AND (g.expires_at IS NULL OR g.expires_at > now())))",
    )
    .bind(project)
    .bind(environment)
    .bind(of_a_user)
    .bind(agent)
    .fetch_optional(c)
    .await
}

/// The secrets, or the environment, that an agent names. `404` when any of it is not there.
async fn secrets_named(
    c: &mut PgConnection,
    input: &AgentAccessRequest,
    named: Option<(String, String)>,
    of_a_user: bool,
) -> Result<What, ApiError> {
    let mut secrets = Vec::with_capacity(input.secret_ids.len());
    for s in &input.secret_ids {
        secrets.push(PublicKind::Secret.resolve(c, s).await?);
    }
    let environment = PublicKind::Environment
        .resolve_opt(c, input.environment_id.as_deref())
        .await?;
    let place: Option<(Uuid, Uuid)> = if let Some((project, environment)) = named {
        let place = place_named(c, input.agent_id, of_a_user, &project, &environment);
        place.await?
    } else if let Some(first) = secrets.first() {
        sql::query_as("SELECT project_id, environment_id FROM secrets WHERE id = $1")
            .bind(first)
            .fetch_optional(&mut *c)
            .await?
    } else {
        sql::query_as("SELECT project_id, id FROM environments WHERE id = $1")
            .bind(environment)
            .fetch_optional(&mut *c)
            .await?
    };
    let (project_id, environment_id) = place.ok_or_else(ApiError::not_found)?;
    if !input.secret_names.is_empty() {
        let found: Vec<Uuid> = sql::query_scalar(
            "SELECT id FROM secrets WHERE environment_id = $1 AND name = ANY($2)",
        )
        .bind(environment_id)
        .bind(&input.secret_names)
        .fetch_all(&mut *c)
        .await?;
        let mut names = input.secret_names.clone();
        names.sort_unstable();
        names.dedup();
        if found.len() != names.len() {
            return Err(ApiError::not_found());
        }
        secrets.extend(found);
    }
    Ok(What::Secrets {
        project_id,
        environment_id,
        secrets,
        can_change: false,
    })
}

/// How the request `acr_...` of `agent` stands, as the state that a held call has (`agent_approvals`): the gateway asks
/// about both in one way. With it the MCP server it is for, by its slug. `None` when the agent made no such request.
pub(crate) async fn stands(
    c: &mut PgConnection,
    agent: Uuid,
    request: &str,
) -> Result<Option<(AccessRequestState, Option<String>)>, sql::Error> {
    let row = sql::query(
        "SELECT r.state, r.closes_at, r.ends_at, r.ended_at, s.slug FROM access_requests r \
         LEFT JOIN mcp_servers s ON s.org_id = r.org_id AND s.id = r.server_id \
         WHERE r.public_id = $1 AND r.agent_id = $2",
    )
    .bind(request)
    .bind(agent)
    .fetch_optional(c)
    .await?;
    row.map(|r| Ok((AccessRequestState::read(&r)?, r.try_get("slug")?)))
        .transpose()
}

/// What the agent may be told: nothing here names a user.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentAccessRequested {
    /// `acr_...`
    pub request_id: String,
    /// Whether the agent's own user has it (`draft`), or whoever may give the access (`open`).
    pub state: AccessRequestState,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub closes_at: OffsetDateTime,
}

#[utoipa::path(
    post,
    path = "/internal/v1/gateway/access-requests",
    operation_id = "agent_access_request",
    tag = "internal",
    summary = "An agent asks for access (gateway only)",
    description = "Goes to the agent's own user first; an agent with no user asks whoever may give the access. Asking again for what already waits answers the same request. `404` for what the agent's user does not see, the same as for what does not exist. For an MCP server the answer is always the same, whether or not the workspace has it.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
    ),
    request_body = AgentAccessRequest,
    responses(
        (status = 200, description = "OK", body = AgentAccessRequested),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn agent_asks(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<AgentAccessRequest>,
) -> Result<Json<AgentAccessRequested>, ApiError> {
    let server = input.mcp_server.clone().zip(input.risk_max);
    let for_secrets = input.project.is_some()
        || input.environment.is_some()
        || input.environment_id.is_some()
        || !input.secret_ids.is_empty()
        || !input.secret_names.is_empty();
    if (server.is_some() && for_secrets)
        || (server.is_none() && (input.mcp_server.is_some() || input.risk_max.is_some()))
    {
        return Err(ApiError::validation(
            "give `mcp_server` with `risk_max` alone, or secrets",
        ));
    }
    let named = input.project.clone().zip(input.environment.clone());
    if server.is_none()
        && named.is_none()
        && (!input.secret_names.is_empty()
            || (input.secret_ids.is_empty() && input.environment_id.is_none()))
    {
        return Err(ApiError::validation(
            "give the ids of secrets, or the names of a project and its environment",
        ));
    }
    if input.secret_ids.len() + input.secret_names.len() > MAX_SECRETS {
        return Err(ApiError::validation(format!(
            "one request names at most {MAX_SECRETS} secrets: ask for the environment instead"
        )));
    }
    let source = state.project_access();
    let (org_id, agent_id) = (org.org_id, input.agent_id);
    let asked = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let agent: Option<(String, Option<Uuid>)> = sql::query_as(concat!(
                    "SELECT a.name, a.owner_user_id FROM agents a WHERE a.id = $1 AND NOT coalesce(",
                    agent_reach::agent_refused!(),
                    ", false)"
                ))
                .bind(input.agent_id)
                .fetch_optional(&mut *c)
                .await?;
                let (name, owner) = agent.ok_or_else(ApiError::not_found)?;
                let what = match server {
                    Some((name, risk)) => What::Server {
                        named: Named::Name(name),
                        risk,
                    },
                    None => secrets_named(c, &input, named, owner.is_some()).await?,
                };
                let mut me = match owner {
                    Some(user) => Me::user(c, source.clone(), org_id, user).await?,
                    None => None,
                };
                let who = For {
                    actor: Actor::Agent(input.agent_id),
                    user: owner.zip(me.as_mut()),
                    agent: Some((input.agent_id, name)),
                };
                let ask = Ask {
                    what,
                    minutes: input.minutes,
                    reason: input.reason,
                    extends: None,
                };
                let (id, _) = open(c, source, org_id, who, ask).await?;
                let row = sql::query(
                    "SELECT public_id, state, closes_at, ends_at, ended_at FROM access_requests WHERE id = $1",
                )
                .bind(id)
                .fetch_one(&mut *c)
                .await?;
                Ok::<_, ApiError>(AgentAccessRequested {
                    request_id: row.try_get("public_id")?,
                    state: AccessRequestState::read(&row)?,
                    closes_at: utc(&row, "closes_at")?,
                })
            })
        })
        .await
        .map_err(|e: ApiError| match e.kind {
            // In words: the gateway tells this answer from that of an API that has no such path.
            Problem::NotFound => ApiError::new(
                Problem::NotFound,
                "Nothing like that is there for this agent to ask for.",
            ),
            _ => e,
        })?;
    tracing::info!(agent_id = %agent_id, "access request opened by an agent");
    Ok(Json(asked))
}
