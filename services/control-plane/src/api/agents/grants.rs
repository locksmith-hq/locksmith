//! An agent's grants: giving, listing and revoking them.

use super::*;

#[utoipa::path(
    post,
    path = "/v1/agents/{agent_id}/grants",
    operation_id = "create_agent_grant",
    tag = "agents",
    summary = "Grant an agent relay use of a secret",
    params(("agent_id" = Uuid, Path, description = "Agent id")),
    request_body = NewAgentGrant,
    responses(
        (status = 201, description = "Created", body = AgentGrant, headers(("Location" = String, description = "URL of the new grant"))),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create_grant(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(agent_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<NewAgentGrant>,
) -> Result<Response, ApiError> {
    if input
        .expires_at
        .is_some_and(|t| t <= OffsetDateTime::now_utc())
    {
        return Err(ApiError::validation("`expires_at` must be in the future"));
    }
    let scope_json = match (input.mode, input.scope.as_ref()) {
        (GrantMode::Relay, None) => None,
        (GrantMode::Relay, Some(_)) => {
            return Err(ApiError::validation(
                "`scope` is only for `delegate` grants",
            ));
        }
        (GrantMode::Delegate, None) => {
            return Err(ApiError::validation("a `delegate` grant needs a `scope`"));
        }
        (GrantMode::Delegate, Some(scope)) => {
            scope.validate().map_err(ApiError::validation)?;
            Some(
                serde_json::to_string(scope)
                    .map_err(|_| ApiError::validation("invalid `scope`"))?,
            )
        }
    };
    let access = state.access(org);
    let source = state.project_access();
    let grant = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                // Only to your own agent or an agent identity, unless you manage the workspace: a
                // person's agent never gets another person's access.
                let people = agent_rights::agent_people(c, agent_id)
                    .await?
                    .ok_or_else(ApiError::not_found)?;
                agent_rights::may_grant_to(&org, &people)?;
                let reach = access.reach(c).await?;
                check_give_secret(c, &reach, &access.caller(), input.secret_id).await?;
                policy::revoke_ended_with_giver(c, &source, org.org_id, agent_id).await?;
                let ends_with_giver = org.user.is_some()
                    && people.person.is_none()
                    && policy::rests_on_a_grant(
                        c,
                        &access.caller(),
                        &reach,
                        policy::Given::Key(input.secret_id),
                    )
                    .await?;
                let default_expiry =
                    input.expires_at.is_none() && agent_identity_expiry_applies(c, agent_id).await?;
                let row = sql::query(concat!(
                    "WITH g AS (INSERT INTO agent_grants (org_id, agent_id, project_id, environment_id, secret_id, mode, \
                       scope, expires_at, created_by, ends_with_giver, created_by_account) \
                     SELECT $1, $2, k.project_id, k.environment_id, k.id, $4, $5::text::jsonb, \
                       COALESCE($6, CASE WHEN $7 THEN now() + $8::interval END), $9, $10, $11 FROM secrets k WHERE k.id = $3 \
                     RETURNING *) \
                     SELECT ",
                    grant_cols!(),
                    " FROM g JOIN secrets s ON s.org_id = g.org_id AND s.id = g.secret_id"
                ))
                .bind(org.org_id)
                .bind(agent_id)
                .bind(input.secret_id)
                .bind(input.mode.as_str())
                .bind(scope_json)
                .bind(input.expires_at)
                .bind(default_expiry)
                .bind(policy::SERVICE_GRANT_LIFETIME)
                .bind(org.user)
                .bind(ends_with_giver)
                .bind(org.held.service_account())
                .fetch_one(&mut *c)
                .await
                .map_err(grant_conflict)?;
                let grant = grant_from_row(&row)?;
                let event = audit::grant_created(
                    org.actor(),
                    grant.id,
                    agent_id,
                    grant.secret_id,
                    grant.mode.audit_code(),
                    grant.expires_at,
                );
                audit::append(c, org.org_id, &event).await?;
                Ok::<_, ApiError>(grant)
            })
        })
        .await?;
    tracing::info!(agent_id = %agent_id, secret_id = %grant.secret_id, grant_id = %grant.id, "agent grant created");
    Ok(created(
        format!("/v1/agents/{agent_id}/grants/{}", grant.id),
        grant,
    ))
}

/// `Ok` when the caller may give an agent relay use of the secret: they see it and may use it themselves, and a
/// restricted or production secret only when they manage the project (GP-2, PK-3). `404` for a secret they do not
/// see, `403 policy-denied` for the rules, `403` otherwise.
pub(crate) async fn check_give_secret(
    c: &mut PgConnection,
    reach: &Reach,
    caller: &Caller,
    secret_id: Uuid,
) -> Result<(), ApiError> {
    let (project_id, environment_id, restricted, production): (Uuid, Uuid, bool, bool) =
        sql::query_as(
            "SELECT s.project_id, s.environment_id, s.restricted OR e.restricted, \
             e.production FROM secrets s \
             JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
             WHERE s.id = $1",
        )
        .bind(secret_id)
        .fetch_optional(&mut *c)
        .await?
        .ok_or_else(ApiError::not_found)?;
    // You can only give what you may use yourself; production and restricted secrets
    // only by the workspace owner or the project's admin (GP-2, PK-3).
    let facts = policy::SecretFacts {
        project_id,
        environment_id,
        secret_id,
        restricted,
        production,
    };
    if !policy::may_see(reach, &facts) {
        return Err(ApiError::not_found());
    }
    // An MCP server's credential is reached through the server's rules. Only a server moved from an old binding
    // still asks for a relay grant on its secret.
    let server_secret: Option<bool> =
        sql::query_scalar("SELECT require_secret_grant FROM mcp_servers WHERE secret_id = $1")
            .bind(secret_id)
            .fetch_optional(&mut *c)
            .await?;
    if server_secret == Some(false) {
        return Err(ApiError::conflict(
            "the secret is an MCP server's credential: give access on the server's rules",
        ));
    }
    let manages = policy::manages_production(caller, &reach.scope, project_id);
    if restricted && !manages {
        return Err(policy::grant_managers_only());
    }
    if production && policy::enabled(c, PolicyKey::ProtectProduction).await? && !manages {
        return Err(policy::production_managers_only());
    }
    if !policy::may_use(c, caller, reach, &facts, &mut Default::default()).await? {
        return Err(ApiError::forbidden());
    }
    Ok(())
}

/// Whether a grant to this agent that names no expiry ends after six months: an agent identity while
/// `agent_identity_grants_expire` is on (GP-7).
pub(crate) async fn agent_identity_expiry_applies(
    c: &mut PgConnection,
    agent_id: Uuid,
) -> Result<bool, ApiError> {
    Ok(policy::agent_person(c, agent_id).await?.is_none()
        && policy::enabled(c, PolicyKey::AgentIdentityGrantsExpire).await?)
}

/// A duplicate grant is a `409` that says so (the generic message speaks of names).
fn grant_conflict(e: sql::Error) -> ApiError {
    let unique = e
        .as_database_error()
        .is_some_and(|d| d.kind() == sqlx_core::error::ErrorKind::UniqueViolation);
    if unique {
        ApiError::new(
            Kind::Conflict,
            "the agent already holds a grant for this secret and mode",
        )
    } else {
        e.into()
    }
}

/// An agent's grants on keys of `visible` projects (`None`: all), by id: its own, and for a person's agent what its
/// person may use.
async fn grants_of(
    c: &mut PgConnection,
    source: Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    visible: Option<&[Uuid]>,
    agent_id: Uuid,
) -> Result<Vec<AgentGrant>, ApiError> {
    let ended = policy::ended_with_giver(
        c,
        &source,
        org_id,
        policy::Passed {
            agents: Some(&[agent_id]),
            keys: None,
        },
    )
    .await?;
    let rows = sql::query(concat!(
        "SELECT ",
        grant_cols!(),
        " FROM agent_grants g JOIN secrets s ON s.org_id = g.org_id AND s.id = g.secret_id \
         WHERE g.agent_id = $1 AND g.id <> ALL($3) AND g.secret_id IS NOT NULL \
         AND ($2::uuid[] IS NULL OR s.project_id = ANY($2)) ORDER BY g.id"
    ))
    .bind(agent_id)
    .bind(visible)
    .bind(ended)
    .fetch_all(&mut *c)
    .await?;
    let mut grants = all(&rows, grant_from_row)?;
    // A person's agent shows what its person may use now (DM-3): its own keys only while its person may
    // use them, and, when it follows its person, every other key its person may use.
    if let Some((reach, follows)) = policy::person_reach(c, source, org_id, agent_id).await? {
        let usable: std::collections::BTreeSet<Uuid> = reach.iter().copied().collect();
        grants.retain(|g| usable.contains(&g.secret_id));
        if follows {
            // As in `agent_reach`: one that came from a request takes nothing away when it ends.
            let over: Vec<Uuid> = sql::query_scalar(
                "SELECT id FROM agent_grants WHERE agent_id = $1 AND request_id IS NOT NULL AND expires_at <= now()",
            )
            .bind(agent_id)
            .fetch_all(&mut *c)
            .await?;
            let relayed: std::collections::BTreeSet<Uuid> = grants
                .iter()
                .filter(|g| g.mode == GrantMode::Relay && !over.contains(&g.id))
                .map(|g| g.secret_id)
                .collect();
            let more: Vec<Uuid> = reach.into_iter().filter(|s| !relayed.contains(s)).collect();
            let named: Vec<(Uuid, String)> = sql::query_as(
                "SELECT s.id, s.name FROM secrets s WHERE s.id = ANY($1) \
                 AND ($2::uuid[] IS NULL OR s.project_id = ANY($2))",
            )
            .bind(&more)
            .bind(visible)
            .fetch_all(&mut *c)
            .await?;
            let now = OffsetDateTime::now_utc();
            grants.extend(
                named
                    .into_iter()
                    .map(|(secret_id, secret_name)| AgentGrant {
                        id: policy::computed_grant_id(agent_id, secret_id),
                        agent_id,
                        secret_id,
                        secret_name,
                        mode: GrantMode::Relay,
                        scope: None,
                        expires_at: None,
                        created_at: now,
                        limits: None,
                    }),
            );
        }
        // And the keys this agent alone was given, whatever its person may use.
        let given = sql::query(
            "SELECT g.id, g.agent_id, g.secret_id, s.name AS secret_name, 'relay' AS mode, NULL::text AS scope, \
               g.expires_at, g.created_at, NULL::text AS limits \
             FROM access_grants g JOIN secrets s ON s.org_id = g.org_id AND s.id = g.secret_id \
             WHERE g.agent_id = $1 AND ($2::uuid[] IS NULL OR s.project_id = ANY($2)) ORDER BY g.id",
        )
        .bind(agent_id)
        .bind(visible)
        .fetch_all(&mut *c)
        .await?;
        grants.extend(all(&given, grant_from_row)?);
    }
    grants.sort_by_key(|g| g.id);
    Ok(grants)
}

/// The most agents one answer of [`list_all_grants`] looks at.
const GRANT_AGENTS: i64 = 50;

/// The most grants in one answer. A person's agent has one for every key its person may use, so one agent of a large
/// workspace can take several answers.
const GRANT_ROWS: usize = 2000;

/// Where an answer of [`list_all_grants`] ended: base64url of the agent and the last of its grants that was sent.
fn grant_cursor(agent: Uuid, grant: Uuid) -> String {
    URL_SAFE_NO_PAD.encode([agent.into_bytes(), grant.into_bytes()].concat())
}

fn read_grant_cursor(cursor: &str) -> Option<(Uuid, Uuid)> {
    let bytes: [u8; 32] = URL_SAFE_NO_PAD.decode(cursor).ok()?.try_into().ok()?;
    let (agent, grant) = bytes.split_at(16);
    Some((Uuid::from_slice(agent).ok()?, Uuid::from_slice(grant).ok()?))
}

#[utoipa::path(
    get,
    path = "/v1/agent-grants",
    operation_id = "list_all_agent_grants",
    tag = "agents",
    summary = "List the grants of every agent (including expired ones)",
    description = "What `GET /v1/agents/{agent_id}/grants` answers for each agent of the agents list, up to 2000 grants at a time. A page can hold few grants or none and still have a next one.",
    params(CursorParams),
    responses(
        (status = 200, description = "The grants of some agents", body = Paged<AgentGrant>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_all_grants(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(params): ApiQuery<CursorParams>,
) -> Result<Json<Paged<AgentGrant>>, ApiError> {
    let from = params
        .cursor
        .as_deref()
        .map(|c| read_grant_cursor(c).ok_or_else(|| ApiError::validation("`cursor` is not valid")))
        .transpose()?;
    let source = state.project_access();
    let access = state.access(org);
    let page = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let agents: Vec<Uuid> = sql::query_scalar(concat!(
                    "SELECT id FROM agents a WHERE ($1::uuid IS NULL OR id >= $1) AND NOT ",
                    agent_rights::agent_person_left!(),
                    " ORDER BY id LIMIT $2"
                ))
                .bind(from.map(|(agent, _)| agent))
                .bind(GRANT_AGENTS)
                .fetch_all(&mut *c)
                .await?;
                let visible =
                    agent_rights::visible_projects(c, &org, &access, Permission::AgentsView)
                        .await?;
                let mut items = Vec::new();
                for agent in &agents {
                    let mut grants =
                        grants_of(c, source.clone(), org.org_id, visible.as_deref(), *agent)
                            .await?;
                    if let Some((_, sent)) = from.filter(|(at, _)| at == agent) {
                        grants.retain(|g| g.id > sent);
                    }
                    items.append(&mut grants);
                    if items.len() > GRANT_ROWS {
                        items.truncate(GRANT_ROWS);
                        let next = items.last().map(|g| grant_cursor(g.agent_id, g.id));
                        return Ok(Paged { items, next });
                    }
                }
                // A full group of agents: there may be more after its last one, all of whose grants are here.
                let next = agents
                    .last()
                    .filter(|_| agents.len() as i64 == GRANT_AGENTS)
                    .map(|last| grant_cursor(*last, Uuid::max()));
                Ok::<_, ApiError>(Paged { items, next })
            })
        })
        .await?;
    Ok(Json(page))
}

#[utoipa::path(
    get,
    path = "/v1/agents/{agent_id}/grants",
    operation_id = "list_agent_grants",
    tag = "agents",
    summary = "List an agent's grants (including expired ones)",
    description = "Grants on one key. A person's agent reaches only what its person may use now: its own grants while its person may use their keys, and, when it follows its person, relay use of every other key its person may use. Those are computed when read, never copied, and each is named by the key's own id; revoking one gives the agent the rest as grants of its own.",
    params(("agent_id" = Uuid, Path, description = "Agent id"), PageParams),
    responses(
        (status = 200, description = "A page of grants", body = Paged<AgentGrant>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_grants(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(agent_id): ApiPath<Uuid>,
    ApiQuery(params): ApiQuery<PageParams>,
) -> Result<Json<Paged<AgentGrant>>, ApiError> {
    let page: Page = params.resolve()?;
    let source = state.project_access();
    let access = state.access(org);
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                exists_or_404(
                    &mut *c,
                    sql::query_scalar("SELECT 1 FROM agents WHERE id = $1").bind(agent_id),
                )
                .await?;
                // Only grants on secrets of projects the caller may open.
                let visible =
                    agent_rights::visible_projects(c, &org, &access, Permission::AgentsView)
                        .await?;
                let grants = grants_of(c, source, org.org_id, visible.as_deref(), agent_id).await?;
                let fetch = usize::try_from(page.fetch()).unwrap_or(usize::MAX);
                Ok::<_, ApiError>(
                    grants
                        .into_iter()
                        .filter(|g| page.after.is_none_or(|after| g.id > after))
                        .take(fetch)
                        .collect::<Vec<_>>(),
                )
            })
        })
        .await?;
    Ok(Json(Paged::new(rows, page, |g| g.id)))
}

#[utoipa::path(
    delete,
    path = "/v1/agents/{agent_id}/grants/{grant_id}",
    operation_id = "delete_agent_grant",
    tag = "agents",
    summary = "Revoke a grant",
    description = "The gateway caches grants for at most 10 seconds; the revocation takes effect within that window.",
    params(("agent_id" = Uuid, Path, description = "Agent id"), ("grant_id" = Uuid, Path, description = "Grant id")),
    responses(
        (status = 204, description = "Revoked"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn delete_grant(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((agent_id, grant_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    revoke_grant_as(&state, org, org.actor(), agent_id, grant_id).await
}

/// Revoke a grant, attributing the `grant.revoked` event to `actor` (the console passes the
/// signed-in person; the MCP tool passes the verified person). Allowed for a workspace manager,
/// the agent's own people, and anyone who could have given the grant (developer or admin on the
/// secret's project; production only for those who manage it). A grant on a secret the caller
/// may not see is a `404`.
pub async fn revoke_grant_as(
    state: &AppState,
    org: OrgBinding,
    actor: ls_audit::Actor,
    agent_id: Uuid,
    grant_id: Uuid,
) -> Result<StatusCode, ApiError> {
    let access = state.access(org);
    let source = state.project_access();
    let status = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let own: Option<(Uuid, String, bool)> = sql::query_as(
                    "SELECT secret_id, mode, request_id IS NOT NULL FROM agent_grants \
                     WHERE id = $1 AND agent_id = $2 AND secret_id IS NOT NULL",
                )
                .bind(grant_id)
                .bind(agent_id)
                .fetch_optional(&mut *c)
                .await?;
                // A key this agent alone was given, whatever its person may use: nothing of its other access changes.
                if own.is_none() {
                    let alone: Option<i32> = sql::query_scalar(
                        "SELECT 1 FROM access_grants WHERE id = $1 AND agent_id = $2",
                    )
                    .bind(grant_id)
                    .bind(agent_id)
                    .fetch_optional(&mut *c)
                    .await?;
                    if alone.is_some() {
                        super::super::access_grants::remove_as(c, &org, &access, actor, grant_id)
                            .await?;
                        return Ok(StatusCode::NO_CONTENT);
                    }
                }
                // Not a grant of its own: a key a user's agent that follows its person gets from that person (DM-3).
                let secret_id = match &own {
                    Some((s, _, _)) => *s,
                    None => policy::person_reach(c, source.clone(), org.org_id, agent_id)
                        .await?
                        .filter(|(_, follows)| *follows)
                        .and_then(|(reach, _)| {
                            reach
                                .into_iter()
                                .find(|s| policy::computed_grant_id(agent_id, *s) == grant_id)
                        })
                        // Not a key that follows the person either.
                        .ok_or_else(ApiError::not_found)?,
                };
                if !org.has(Permission::AgentsStop) {
                    let could = agent_rights::could_give(c, &access, secret_id)
                        .await?
                        .ok_or_else(ApiError::not_found)?;
                    let own = agent_rights::agent_people(c, agent_id)
                        .await?
                        .is_some_and(|p| agent_rights::owns(&org, &p));
                    if !could && !own {
                        return Err(org.refused(Permission::AgentsStop, ApiError::forbidden()));
                    }
                }
                let status = if let Some((_, mode, asked)) = &own {
                    let n = sql::query("DELETE FROM agent_grants WHERE id = $1 AND agent_id = $2")
                        .bind(grant_id)
                        .bind(agent_id)
                        .execute(&mut *c)
                        .await?
                        .rows_affected();
                    let status = deleted_or_404(n)?;
                    // A person's agent that loses one grant keeps the ones it has from now on, instead of following
                    // its person (and getting this one back): every other key its person may use becomes its own. One
                    // that came from a request only added to that, so it goes alone.
                    if !asked {
                        policy::narrow_to_own_grants(
                            c,
                            source,
                            org.org_id,
                            agent_id,
                            (mode == "relay").then_some(secret_id),
                        )
                        .await?;
                        sql::query(
                            "UPDATE agent_profiles SET follows_person = false WHERE agent_id = $1",
                        )
                        .bind(agent_id)
                        .execute(&mut *c)
                        .await?;
                    }
                    status
                } else {
                    // It keeps every other key its person may use, as grants of its own from now on.
                    policy::narrow_to_own_grants(c, source, org.org_id, agent_id, Some(secret_id))
                        .await?;
                    StatusCode::NO_CONTENT
                };
                audit::append(
                    c,
                    org.org_id,
                    &audit::grant_revoked(actor, grant_id, agent_id),
                )
                .await?;
                Ok::<_, ApiError>(status)
            })
        })
        .await?;
    tracing::info!(agent_id = %agent_id, grant_id = %grant_id, "agent grant revoked");
    Ok(status)
}
