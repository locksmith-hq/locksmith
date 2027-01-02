//! The grants of an agent, for the gateway.

use super::*;

/// One unexpired grant, as the gateway needs it. Ids, a name and a mode: never a value.
#[derive(Debug, Serialize, ToSchema)]
pub struct ActiveGrant {
    pub grant_id: Uuid,
    pub secret_id: Uuid,
    /// The secret's public id (`sec_...`): what an agent and its user see and type.
    pub secret_public_id: String,
    pub secret_name: String,
    /// The secret's project and environment, by name, so two keys with one name can be told apart.
    pub project_name: String,
    pub environment_name: String,
    pub mode: GrantMode,
    /// The allow-list of a `delegate` grant; `null` for `relay`.
    pub scope: Option<GrantScope>,
    /// `null` when the grant does not expire. The gateway must still refuse it at or after this
    /// time, even while cached.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    /// The secret's newest version, so an agent can relay without naming one; `null` when the
    /// secret has no version yet.
    pub current_version: Option<i32>,
    /// Limits every call through this grant must pass (agent data model v2, V5): the agent's own, then the
    /// grant's, each present only when set. The gateway checks each and the strictest decides.
    #[schema(value_type = Vec<ls_agent_token::limits::Limits>)]
    pub limits: Vec<ls_agent_token::limits::Limits>,
    /// How many of `limits`, from the front, are the agent's own (0 or 1). The gateway counts their rates by
    /// agent, whichever key the agent reaches, and the grant's by grant.
    pub agent_docs: usize,
    /// The grant each of the other `limits` is on, in the same order. An owner's or admin's limits on a whole
    /// environment or project also hold for a key in it that the agent has a grant of its own on.
    /// Limits of the key's environment have the environment's id here.
    pub limit_grants: Vec<Uuid>,
}

/// An agent's unexpired grants at the time of the request.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentGrantSet {
    pub agent_id: Uuid,
    pub items: Vec<ActiveGrant>,
}

/// One key an agent may use, to show it. It leaves out the grant's scope and limits, so it cannot stand in for an
/// [`ActiveGrant`] when a call is checked.
#[derive(Debug, Serialize, ToSchema)]
pub struct ListedGrant {
    pub grant_id: Uuid,
    pub secret_id: Uuid,
    /// The secret's public id (`sec_...`).
    pub secret_public_id: String,
    pub secret_name: String,
    pub project_name: String,
    pub environment_name: String,
    pub mode: GrantMode,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    pub current_version: Option<i32>,
}

/// One page of the keys an agent may use now, by secret.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentGrantPage {
    pub agent_id: Uuid,
    pub items: Vec<ListedGrant>,
    /// The `after` of the next page; absent on the last one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// The answer to each way of asking: whole grants, or a page to show.
#[derive(Debug, Serialize, ToSchema)]
#[serde(untagged)]
pub enum AgentGrantAnswer {
    Set(AgentGrantSet),
    Page(AgentGrantPage),
}

/// The most secrets one read of `secrets` names.
const MAX_ASKED_SECRETS: usize = 100;

/// The most grants in one page.
const MAX_GRANT_PAGE: usize = 1000;

/// What to read. With none of them (a gateway older than these) the answer is every grant, whole.
#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct AgentGrantParams {
    /// Only the grants on these secrets: ids or public ids (`sec_...`), separated by commas, at most 100. One the
    /// agent may not use, or that does not exist, is left out. Not together with `limit`.
    secrets: Option<String>,
    /// A page of at most this many grants (1 to 1000), without their scope and limits.
    limit: Option<usize>,
    /// The `next` of the previous page.
    after: Option<String>,
}

/// Where a page ended: base64url of the secret and whether its `delegate` grant was the last one sent.
type PageEnd = (Uuid, bool);

fn page_key(g: &Reached) -> PageEnd {
    (g.secret_id, g.mode == GrantMode::Delegate)
}

fn page_cursor((secret, delegate): PageEnd) -> String {
    let mut bytes = secret.as_bytes().to_vec();
    bytes.push(u8::from(delegate));
    URL_SAFE_NO_PAD.encode(bytes)
}

fn read_page_cursor(cursor: &str) -> Option<PageEnd> {
    let bytes: [u8; 17] = URL_SAFE_NO_PAD.decode(cursor).ok()?.try_into().ok()?;
    let (secret, mode) = bytes.split_at(16);
    Some((Uuid::from_slice(secret).ok()?, mode == [1]))
}

/// What [`AgentGrantParams`] asks for.
enum Asked {
    All,
    Secrets {
        ids: Vec<Uuid>,
        public: Vec<String>,
    },
    Page {
        limit: usize,
        after: Option<PageEnd>,
    },
}

impl AgentGrantParams {
    fn read(self) -> Result<Asked, ApiError> {
        match (self.secrets, self.limit, self.after) {
            (None, None, None) => Ok(Asked::All),
            (Some(names), None, None) => {
                let (mut ids, mut public) = (Vec::new(), Vec::new());
                for name in names.split(',') {
                    if let Ok(id) = Uuid::parse_str(name) {
                        ids.push(id);
                    } else if public_id::Kind::Secret.is(name) {
                        public.push(name.to_owned());
                    } else {
                        return Err(ApiError::validation("`secrets` holds ids of secrets"));
                    }
                }
                if ids.len() + public.len() > MAX_ASKED_SECRETS {
                    return Err(ApiError::validation(format!(
                        "`secrets` names at most {MAX_ASKED_SECRETS} secrets"
                    )));
                }
                Ok(Asked::Secrets { ids, public })
            }
            (None, Some(limit), after) if (1..=MAX_GRANT_PAGE).contains(&limit) => {
                let after = after
                    .map(|a| read_page_cursor(&a))
                    .map(|end| end.ok_or_else(|| ApiError::validation("invalid `after`")))
                    .transpose()?;
                Ok(Asked::Page { limit, after })
            }
            (None, Some(_), _) => Err(ApiError::validation(format!(
                "`limit` must be between 1 and {MAX_GRANT_PAGE}"
            ))),
            _ => Err(ApiError::validation(
                "`secrets` goes alone, and `after` with `limit`",
            )),
        }
    }
}

/// A secret as the grant reads name it.
struct SecretFacts {
    public_id: String,
    name: String,
    project_name: String,
    environment_name: String,
    current_version: Option<i32>,
}

async fn facts_of(
    c: &mut sql::PgConnection,
    secrets: &[Uuid],
) -> Result<BTreeMap<Uuid, SecretFacts>, ApiError> {
    let rows = sql::query(
        "SELECT s.id, s.public_id, s.name, pr.name AS project_name, en.name AS environment_name, \
           (SELECT max(v.version) FROM secret_versions v WHERE v.secret_id = s.id) AS current_version \
         FROM secrets s \
         JOIN projects pr ON pr.org_id = s.org_id AND pr.id = s.project_id \
         JOIN environments en ON en.org_id = s.org_id AND en.id = s.environment_id \
         WHERE s.id = ANY($1)",
    )
    .bind(secrets)
    .fetch_all(c)
    .await?;
    rows.iter()
        .map(|r| {
            Ok((
                r.try_get("id")?,
                SecretFacts {
                    public_id: r.try_get("public_id")?,
                    name: r.try_get("name")?,
                    project_name: r.try_get("project_name")?,
                    environment_name: r.try_get("environment_name")?,
                    current_version: r.try_get("current_version")?,
                },
            ))
        })
        .collect()
}

#[utoipa::path(
    get,
    path = "/internal/v1/agents/{agent_id}/grants",
    operation_id = "get_internal_agent_grants",
    tag = "internal",
    summary = "List an agent's unexpired grants (gateway only)",
    description = "The gateway calls this with the agent id and org id from a verified agent token. An agent that does not exist in the org (deleted, or another org's) is a `404`. To check a call it names the secrets the call uses (`secrets`); to show an agent its keys it reads pages (`limit`, `after`).",
    params(
        AgentGrantParams,
        ("agent_id" = Uuid, Path, description = "Agent id (the token's `sub`)"),
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
    ),
    responses(
        (status = 200, description = "Unexpired grants", body = AgentGrantAnswer),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn agent_grants(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(agent_id): ApiPath<Uuid>,
    ApiQuery(params): ApiQuery<AgentGrantParams>,
) -> Result<Json<AgentGrantAnswer>, ApiError> {
    let asked = params.read()?;
    let source = state.project_access();
    let org_id = org.org_id;
    let answer = state
        .db()
        .with_org(org.org_id, move |c| {
            Box::pin(async move {
                exists_or_404(
                    &mut *c,
                    sql::query_scalar("SELECT 1 FROM agents WHERE id = $1").bind(agent_id),
                )
                .await?;
                // A person's agent gets what its person may use now (GP-2, DM-3): role changes, new secrets and
                // policy changes reach the gateway within its grant cache.
                let among = match asked {
                    Asked::All => None,
                    Asked::Secrets { mut ids, public } => {
                        if !public.is_empty() {
                            let named: Vec<Uuid> = sql::query_scalar(
                                "SELECT id FROM secrets WHERE public_id = ANY($1)",
                            )
                            .bind(&public)
                            .fetch_all(&mut *c)
                            .await?;
                            ids.extend(named);
                        }
                        Some(ids)
                    }
                    Asked::Page { limit, after } => {
                        let reached = reached(c, source, org_id, agent_id).await?;
                        return grant_page(c, agent_id, reached, limit, after)
                            .await
                            .map(AgentGrantAnswer::Page);
                    }
                };
                let reached = reached_among(c, source, org_id, agent_id, among.as_deref()).await?;
                grant_set(c, agent_id, reached)
                    .await
                    .map(AgentGrantAnswer::Set)
            })
        })
        .await?;
    let grants = match &answer {
        AgentGrantAnswer::Set(s) => s.items.len(),
        AgentGrantAnswer::Page(p) => p.items.len(),
    };
    tracing::info!(agent_id = %agent_id, grants, "agent grants served");
    Ok(Json(answer))
}

/// The grants whole, as a call is checked against them.
async fn grant_set(
    c: &mut sql::PgConnection,
    agent_id: Uuid,
    reached: Vec<Reached>,
) -> Result<AgentGrantSet, ApiError> {
    let agent_limits: Option<String> =
        sql::query_scalar("SELECT limits::text FROM agents WHERE id = $1")
            .bind(agent_id)
            .fetch_one(&mut *c)
            .await?;
    let agent_limits: Option<ls_agent_token::limits::Limits> = agent_limits
        .map(|t| serde_json::from_str(&t))
        .transpose()
        .map_err(|_| ApiError::bare(Kind::Internal))?;
    let secrets: Vec<Uuid> = reached.iter().map(|g| g.secret_id).collect();
    let facts = facts_of(c, &secrets).await?;
    let items = reached
        .into_iter()
        .filter_map(|g| {
            let f = facts.get(&g.secret_id)?;
            let (limit_grants, limits): (Vec<Uuid>, Vec<_>) = g.limits.into_iter().unzip();
            Some(ActiveGrant {
                grant_id: g.grant_id,
                secret_id: g.secret_id,
                secret_public_id: f.public_id.clone(),
                secret_name: f.name.clone(),
                project_name: f.project_name.clone(),
                environment_name: f.environment_name.clone(),
                mode: g.mode,
                scope: g.scope,
                expires_at: g.expires_at,
                current_version: f.current_version,
                limits: agent_limits.iter().cloned().chain(limits).collect(),
                agent_docs: usize::from(agent_limits.is_some()),
                limit_grants,
            })
        })
        .collect();
    Ok(AgentGrantSet { agent_id, items })
}

/// The `limit` grants after `after`, by secret.
async fn grant_page(
    c: &mut sql::PgConnection,
    agent_id: Uuid,
    mut reached: Vec<Reached>,
    limit: usize,
    after: Option<PageEnd>,
) -> Result<AgentGrantPage, ApiError> {
    reached.retain(|g| after.is_none_or(|end| page_key(g) > end));
    reached.sort_by_key(page_key);
    let more = reached.len() > limit;
    reached.truncate(limit);
    let next = reached
        .last()
        .filter(|_| more)
        .map(|g| page_cursor(page_key(g)));
    let secrets: Vec<Uuid> = reached.iter().map(|g| g.secret_id).collect();
    let facts = facts_of(c, &secrets).await?;
    let items = reached
        .into_iter()
        .filter_map(|g| {
            let f = facts.get(&g.secret_id)?;
            Some(ListedGrant {
                grant_id: g.grant_id,
                secret_id: g.secret_id,
                secret_public_id: f.public_id.clone(),
                secret_name: f.name.clone(),
                project_name: f.project_name.clone(),
                environment_name: f.environment_name.clone(),
                mode: g.mode,
                expires_at: g.expires_at,
                current_version: f.current_version,
            })
        })
        .collect();
    Ok(AgentGrantPage {
        agent_id,
        items,
        next,
    })
}
