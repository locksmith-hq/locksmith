//! Opening a request, and what is checked before.

use super::*;

/// A request to make.
pub(super) struct Ask {
    pub(super) what: What,
    pub(super) minutes: i32,
    pub(super) reason: String,
    /// More time for this one, so having the access is no reason to refuse.
    pub(super) extends: Option<Uuid>,
}

/// What is asked for.
pub(super) enum What {
    /// Secrets of one environment; none for all of it.
    Secrets {
        project_id: Uuid,
        environment_id: Uuid,
        secrets: Vec<Uuid>,
        can_change: bool,
    },
    /// An MCP server's tools up to a risk.
    Server { named: Named, risk: RuleRisk },
}

/// Which MCP server.
pub(super) enum Named {
    Id(Uuid),
    /// As an agent calls it, which may be no server of the workspace.
    Name(String),
}

/// What is asked for, checked: the columns that say it, and what decides who answers.
#[derive(Default)]
struct Checked {
    project_id: Option<Uuid>,
    environment_id: Option<Uuid>,
    can_change: bool,
    secrets: Vec<Uuid>,
    names: Vec<String>,
    server_id: Option<Uuid>,
    /// The server's name, or what the agent called it.
    server_name: Option<String>,
    /// Whether an agent asked by that name.
    by_name: bool,
    risk: Option<RuleRisk>,
    /// Whether the agent's user has it. The user's own answer is then all it takes.
    user_has: bool,
}

/// Who a request is for.
pub(super) struct For<'a> {
    pub(super) actor: Actor,
    /// The user, or the agent's user, with what they reach. `None`: an agent that has no user.
    pub(super) user: Option<(Uuid, &'a mut Me)>,
    pub(super) agent: Option<(Uuid, String)>,
}

/// Checks and keeps a request, and answers its id and whether it is new: asking again for what already waits is the same
/// request.
pub(super) async fn open(
    c: &mut PgConnection,
    source: Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    mut who: For<'_>,
    ask: Ask,
) -> Result<(Uuid, bool), ApiError> {
    let reason = ask.reason.trim();
    if reason.is_empty()
        || reason.chars().count() > 500
        || reason.chars().any(|ch| ch.is_control() && ch != '\n')
    {
        return Err(ApiError::validation("`reason` is 1 to 500 characters"));
    }
    let user_id = who.user.as_ref().map(|(id, _)| *id);
    let agent_id = who.agent.as_ref().map(|(id, _)| *id);
    // One asker's requests are made one after the other, so the limits and "the same request" hold.
    sql::query("SELECT pg_advisory_xact_lock(hashtextextended('access_request:' || $1::text, 0))")
        .bind(agent_id.or(user_id))
        .execute(&mut *c)
        .await?;
    let extends = ask.extends;
    let it = match ask.what {
        What::Secrets { .. } => {
            check_secrets(
                c,
                source.clone(),
                org_id,
                &mut who,
                ask.what,
                ask.minutes,
                extends,
            )
            .await?
        }
        What::Server { named, risk } => {
            check_server(
                c,
                source.clone(),
                org_id,
                &who,
                (named, risk),
                ask.minutes,
                extends,
            )
            .await?
        }
    };

    // The same request, by the same user or agent. For a server an agent names, the same name: two names of one server
    // that were one request would tell the agent that it is there.
    macro_rules! same {
        ($more:literal) => {
            concat!(
                "SELECT r.id FROM access_requests r WHERE r.user_id IS NOT DISTINCT FROM $1 \
                   AND r.agent_id IS NOT DISTINCT FROM $2 AND r.environment_id IS NOT DISTINCT FROM $3 \
                   AND r.can_change = $4 \
                   AND $5::uuid[] = ARRAY(SELECT i.secret_id FROM access_request_items i \
                         WHERE i.org_id = r.org_id AND i.request_id = r.id ORDER BY i.secret_id) \
                   AND CASE WHEN $10 THEN lower(r.server_name) = lower($7) \
                            ELSE r.server_id IS NOT DISTINCT FROM $6 END \
                   AND r.risk_max IS NOT DISTINCT FROM $8 AND ",
                $more,
                " ORDER BY r.id DESC LIMIT 1"
            )
        };
    }
    let waiting =
        same!("r.state IN ('draft', 'open') AND r.closes_at > now() AND $9::text IS NOT NULL");
    let denied = same!("r.state = 'denied' AND r.decided_at > now() - $9::interval");
    for (text, waits) in [(waiting, true), (denied, false)] {
        let found: Option<Uuid> = sql::query_scalar(text)
            .bind(user_id)
            .bind(agent_id)
            .bind(it.environment_id)
            .bind(it.can_change)
            .bind(&it.secrets)
            .bind(it.server_id)
            .bind(&it.server_name)
            .bind(it.risk.map(RuleRisk::as_str))
            .bind(DENIED_FOR)
            .bind(it.by_name)
            .fetch_optional(&mut *c)
            .await?;
        match found {
            Some(id) if waits => return Ok((id, false)),
            Some(_) => {
                return Err(ApiError::conflict(
                    "This was denied less than an hour ago. Read the answer, and ask again later if something changed.",
                ));
            }
            None => {}
        }
    }
    let count: i64 = sql::query_scalar(
        "SELECT count(*) FROM access_requests WHERE state IN ('draft', 'open') AND closes_at > now() \
         AND CASE WHEN $2::uuid IS NULL THEN user_id = $1 AND agent_id IS NULL ELSE agent_id = $2 END",
    )
    .bind(user_id)
    .bind(agent_id)
    .fetch_one(&mut *c)
    .await?;
    let most = if agent_id.is_some() {
        MAX_OPEN_AGENT
    } else {
        MAX_OPEN_USER
    };
    if count >= most {
        return Err(ApiError::new(
            Problem::TooManyRequests,
            format!(
                "{most} requests wait for an answer already. One of them has to be answered or taken back first."
            ),
        ));
    }

    // An agent asks its own user first. More time that its user asks for goes on at once, unless they have the access
    // themselves and can say yes.
    let draft = agent_id.is_some() && user_id.is_some() && (extends.is_none() || it.user_has);
    let id: Uuid = sql::query_scalar(
        "INSERT INTO access_requests (org_id, project_id, environment_id, can_change, minutes, reason, user_id, \
           agent_id, agent_name, extends_id, state, closes_at, sent_at, server_id, server_name, risk_max) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now() + $12::interval, \
           CASE WHEN $11 = 'open' THEN now() END, $13, $14, $15) RETURNING id",
    )
    .bind(org_id)
    .bind(it.project_id)
    .bind(it.environment_id)
    .bind(it.can_change)
    .bind(ask.minutes)
    .bind(reason)
    .bind(user_id)
    .bind(agent_id)
    .bind(who.agent.as_ref().map(|(_, name)| name))
    .bind(extends)
    .bind(if draft { "draft" } else { "open" })
    .bind(waits(agent_id))
    .bind(it.server_id)
    .bind(&it.server_name)
    .bind(it.risk.map(RuleRisk::as_str))
    .fetch_one(&mut *c)
    .await?;
    sql::query(
        "INSERT INTO access_request_items (org_id, request_id, secret_id, secret_name) \
         SELECT $1, $2, s, n FROM unnest($3::uuid[], $4::text[]) AS t (s, n)",
    )
    .bind(org_id)
    .bind(id)
    .bind(&it.secrets)
    .bind(&it.names)
    .execute(&mut *c)
    .await?;
    let about = AccessRequestFacts {
        request_id: id,
        project_id: it.project_id,
        environment_id: it.environment_id,
        server_id: it.server_id,
        user: user_id,
        agent: agent_id,
    };
    if !draft {
        ask_first(c, &source, org_id, id).await?;
    }
    let event = audit::access_request_opened(who.actor, org_id, &about);
    audit::append(c, org_id, &event).await?;
    if !draft {
        let event = audit::access_request_sent(who.actor, org_id, &about);
        audit::append(c, org_id, &event).await?;
    }
    Ok((id, true))
}

fn has_already(agent: bool) -> ApiError {
    ApiError::conflict(if agent {
        "This agent has this access already."
    } else {
        "You have this access already."
    })
}

/// Checks an ask for secrets or an environment.
async fn check_secrets(
    c: &mut PgConnection,
    source: Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    who: &mut For<'_>,
    what: What,
    minutes: i32,
    extends: Option<Uuid>,
) -> Result<Checked, ApiError> {
    let What::Secrets {
        project_id,
        environment_id,
        secrets: mut ids,
        can_change,
    } = what
    else {
        return Err(ApiError::bare(Problem::Internal));
    };
    ids.sort_unstable();
    ids.dedup();
    if ids.len() > MAX_SECRETS {
        return Err(ApiError::validation(format!(
            "one request names at most {MAX_SECRETS} secrets: ask for the environment instead"
        )));
    }
    let agent_id = who.agent.as_ref().map(|(id, _)| *id);
    if agent_id.is_some() && can_change {
        return Err(ApiError::validation(
            "an agent uses secrets and never changes them",
        ));
    }
    let production: bool =
        sql::query_scalar("SELECT production FROM environments WHERE id = $1 AND project_id = $2")
            .bind(environment_id)
            .bind(project_id)
            .fetch_optional(&mut *c)
            .await?
            .ok_or_else(ApiError::not_found)?;
    let secrets = facts_of(c, project_id, environment_id, &ids).await?;
    if secrets.len() != ids.len() {
        return Err(ApiError::not_found());
    }
    let (facts, names): (Vec<SecretFacts>, Vec<String>) = secrets.into_iter().unzip();
    if let Some((_, me)) = &who.user {
        // Asking is no way to find out what exists: what they do not see is the same as what is not there.
        let sees = if facts.is_empty() {
            me.reach.scope.role_on(project_id).is_some()
                || me.reach.granted_in(project_id, environment_id).is_some()
        } else {
            facts.iter().all(|f| policy::may_see(&me.reach, f))
        };
        if !sees {
            return Err(ApiError::not_found());
        }
    }
    check_minutes(minutes, longest(production))?;
    let of_a_server: bool = sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM mcp_servers WHERE secret_id = ANY($1) AND NOT require_secret_grant)",
    )
    .bind(&ids)
    .fetch_one(&mut *c)
    .await?;
    if of_a_server {
        return Err(ApiError::conflict(
            "This secret is how an MCP server signs in. Ask for access to the server instead.",
        ));
    }

    let mut user_has = false;
    if let Some((_, me)) = &mut who.user {
        user_has = me
            .has(c, project_id, environment_id, &facts, can_change)
            .await?;
    }
    if extends.is_none() {
        let already = match agent_id {
            None => user_has,
            Some(agent) => {
                let place = (project_id, environment_id);
                agent_has(c, source, org_id, agent, &ids, user_has, place).await?
            }
        };
        if already {
            return Err(has_already(agent_id.is_some()));
        }
    }
    Ok(Checked {
        project_id: Some(project_id),
        environment_id: Some(environment_id),
        can_change,
        secrets: ids,
        names,
        user_has,
        ..Checked::default()
    })
}

/// Checks an ask for an MCP server. Every user sees the workspace's servers, so they hear at once when there is nothing
/// to ask for. An agent that does not reach the server hears nothing it could tell from no server at all.
async fn check_server(
    c: &mut PgConnection,
    source: Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    who: &For<'_>,
    (named, risk): (Named, RuleRisk),
    minutes: i32,
    extends: Option<Uuid>,
) -> Result<Checked, ApiError> {
    check_minutes(minutes, longest(needs_code(false, Some(risk))))?;
    let mut it = Checked {
        risk: Some(risk),
        ..Checked::default()
    };
    let id = match named {
        Named::Id(id) => Some(id),
        Named::Name(name) => {
            let fits = !name.trim().is_empty()
                && name.chars().count() <= 100
                && !name.chars().any(char::is_control);
            if !fits {
                return Err(ApiError::validation(
                    "`mcp_server` is the server's name, 1 to 100 characters",
                ));
            }
            let name = name.trim().to_owned();
            let id = mcp_servers::server_named(c, &name).await?;
            it.server_name = Some(name);
            it.by_name = true;
            id
        }
    };
    let Some(id) = id else {
        return Ok(it);
    };
    let server = mcp_servers::load_server(c, id, false).await?;
    let me = who.user.as_ref();
    it.user_has = me.is_some_and(|(_, me)| me.opens_for_own(id));
    let asked_for = match (&who.agent, me) {
        (Some((agent, _)), _) => AskedFor::Agent(*agent),
        (None, Some((user, _))) => AskedFor::User(*user),
        (None, None) => return Err(ApiError::bare(Problem::Internal)),
    };
    if who.agent.is_none() && it.user_has {
        return Err(ApiError::conflict(
            "You set the access to this server yourself: add a rule on its page.",
        ));
    }
    if extends.is_none() {
        let would = mcp_servers::would_open(c, &source, org_id, &server, asked_for, risk).await?;
        if who.agent.is_none() || would.reached {
            if would.opens == 0 {
                return Err(ApiError::conflict(
                    "This would open no more tools: they are open already, or a rule keeps them closed, or nobody has \
                     reviewed them yet.",
                ));
            }
            if !would.new {
                return Err(has_already(who.agent.is_some()));
            }
        }
    }
    it.server_id = Some(id);
    it.server_name.get_or_insert(server.display_name);
    Ok(it)
}

pub(super) fn waits(agent: Option<Uuid>) -> &'static str {
    if agent.is_some() {
        AGENT_WAITS
    } else {
        USER_WAITS
    }
}

/// Whether the agent may use all of it now. A whole environment counts when the agent follows a user who has it, or
/// holds a grant on all of it.
async fn agent_has(
    c: &mut PgConnection,
    source: Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    agent: Uuid,
    secrets: &[Uuid],
    user_has: bool,
    (project_id, environment_id): (Uuid, Uuid),
) -> Result<bool, ApiError> {
    if !secrets.is_empty() {
        let reached = agent_reach::reached_among(c, source, org_id, agent, Some(secrets)).await?;
        return Ok(secrets.iter().all(|s| {
            reached
                .iter()
                .any(|g| g.secret_id == *s && g.mode == agent_reach::GrantMode::Relay)
        }));
    }
    let person = policy::agent_person(c, agent).await?;
    if user_has && person.is_some_and(|(_, follows)| follows) {
        return Ok(true);
    }
    // What the agent alone was given, then its own grant, which for a user's agent needs its user to have it too.
    Ok(sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM access_grants WHERE agent_id = $1 AND project_id = $2 AND secret_id IS NULL \
             AND (environment_id IS NULL OR environment_id = $3) AND expires_at > now()) \
           OR ($4 AND EXISTS (SELECT 1 FROM agent_grants WHERE agent_id = $1 AND project_id = $2 AND secret_id IS NULL \
             AND (environment_id IS NULL OR environment_id = $3) AND (expires_at IS NULL OR expires_at > now()) \
             AND (includes_restricted OR NOT EXISTS (SELECT 1 FROM secrets s \
               JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
               WHERE s.environment_id = $3 AND (s.restricted OR e.restricted)))))",
    )
    .bind(agent)
    .bind(project_id)
    .bind(environment_id)
    .bind(user_has || person.is_none())
    .fetch_one(&mut *c)
    .await?)
}
