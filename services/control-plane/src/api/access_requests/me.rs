//! What the caller may see, give and decide.

use super::*;

/// Who asks, or answers, with what they reach now.
pub(crate) struct Me {
    pub(super) caller: Caller,
    pub(super) reach: Reach,
    /// Whether they reach production, per project ([`policy::may_use`]).
    production: BTreeMap<Uuid, bool>,
    /// The MCP servers whose steward group they are in.
    pub(super) stewards: Vec<Uuid>,
    /// The users who report to them.
    pub(super) reports: Vec<Uuid>,
    source: Arc<dyn ProjectAccessSource>,
}

impl Me {
    pub(super) async fn read(
        c: &mut PgConnection,
        access: &Access,
        source: Arc<dyn ProjectAccessSource>,
    ) -> Result<Self, ApiError> {
        let caller = access.caller();
        let stewards = sql::query_scalar(
            "SELECT s.id FROM mcp_servers s JOIN group_members m ON m.org_id = s.org_id \
               AND m.group_id = s.steward_group_id WHERE m.user_id = $1",
        )
        .bind(caller.user)
        .fetch_all(&mut *c)
        .await?;
        let reports = match caller.user {
            Some(me) => source.reports_of(c, caller.org_id, me).await?,
            None => Vec::new(),
        };
        Ok(Self {
            caller,
            reach: access.reach(c).await?,
            production: BTreeMap::new(),
            stewards,
            reports,
            source,
        })
    }

    /// Reads anew whether the user the request is for reports to them, before they answer it.
    pub(super) async fn check_report(
        &mut self,
        c: &mut PgConnection,
        request: Uuid,
    ) -> Result<(), ApiError> {
        let user: Option<Option<Uuid>> =
            sql::query_scalar("SELECT user_id FROM access_requests WHERE id = $1")
                .bind(request)
                .fetch_optional(&mut *c)
                .await?;
        let (Some(me), Some(Some(user))) = (self.caller.user, user) else {
            return Ok(());
        };
        let source = self.source.clone();
        let manager = source.manager_of(c, self.caller.org_id, user).await?;
        self.reports.retain(|u| *u != user);
        if manager == Some(me) {
            self.reports.push(user);
        }
        Ok(())
    }

    /// Whether they set the access rules of every MCP server.
    pub(super) fn runs_servers(&self) -> bool {
        self.caller.has(Permission::McpServers) || self.caller.has(Permission::McpRules)
    }

    /// Whether they set the access rules of this one, and so answer requests for it. With no id (the workspace has no
    /// such server): whether they do everywhere.
    fn runs(&self, server: Option<Uuid>) -> bool {
        self.runs_servers() || server.is_some_and(|s| self.stewards.contains(&s))
    }

    /// Whether they may open this server's tools to themselves and their own agents: as `runs`, but not with
    /// `mcp.rules` alone, as when they add a rule by hand.
    pub(super) fn opens_for_own(&self, server: Uuid) -> bool {
        self.caller.has(Permission::McpServers) || self.stewards.contains(&server)
    }

    /// `user` as they are now in the workspace, whoever calls. `None` when they have left it.
    pub(super) async fn user(
        c: &mut PgConnection,
        source: Arc<dyn ProjectAccessSource>,
        org_id: Uuid,
        user: Uuid,
    ) -> Result<Option<Self>, ApiError> {
        match policy::person_caller(c, org_id, user).await? {
            Some(caller) => {
                let access = Access::for_caller(source.clone(), caller);
                Ok(Some(Self::read(c, &access, source).await?))
            }
            None => Ok(None),
        }
    }

    /// Whether they have all of it already: every secret, or the whole environment when none is named.
    pub(super) async fn has(
        &mut self,
        c: &mut PgConnection,
        project_id: Uuid,
        environment_id: Uuid,
        secrets: &[SecretFacts],
        change: bool,
    ) -> Result<bool, ApiError> {
        let allowed = |r: Result<(), ApiError>| match r {
            Ok(()) => Ok(true),
            Err(e) if e.is_refusal() => Ok(false),
            Err(e) => Err(e),
        };
        if secrets.is_empty() {
            if !change
                && self
                    .reach
                    .granted_environment(project_id, environment_id)
                    .is_some()
            {
                return Ok(true);
            }
            let writes = allowed(
                policy::check_environment_write(
                    c,
                    &self.caller,
                    &self.reach,
                    project_id,
                    environment_id,
                    false,
                )
                .await,
            )?;
            if !writes {
                return Ok(false);
            }
            // Its restricted secrets are for fewer users than the rest of it.
            let restricted: Vec<Uuid> = sql::query_scalar(
                "SELECT id FROM secrets WHERE project_id = $1 AND environment_id = $2 AND restricted",
            )
            .bind(project_id)
            .bind(environment_id)
            .fetch_all(&mut *c)
            .await?;
            for (f, _) in facts_of(c, project_id, environment_id, &restricted).await? {
                let has = if change {
                    allowed(policy::check_write(c, &self.caller, &self.reach, &f).await)?
                } else {
                    policy::may_use(c, &self.caller, &self.reach, &f, &mut self.production).await?
                };
                if !has {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        for f in secrets {
            let has = if change {
                allowed(policy::check_write(c, &self.caller, &self.reach, f).await)?
            } else {
                policy::may_use(c, &self.caller, &self.reach, f, &mut self.production).await?
            };
            if !has {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn manages(&self, project_id: Uuid) -> bool {
        policy::manages_production(&self.caller, &self.reach.scope, project_id)
    }

    /// Whether they may give what the request asks for.
    pub(super) fn may_give(&self, r: &AccessRequest) -> bool {
        match (&r.server, r.project_id) {
            (Some(server), _) => self.runs(server.id),
            (None, Some(project)) => self.manages(project),
            (None, None) => false,
        }
    }

    /// Whether the request waits for them as the manager of the user it is for: they may give what they may use
    /// themselves by a role or a lasting grant, and never production, a restricted secret or tools that delete. Those
    /// take whoever may give them to anyone ([`Self::may_give`]).
    pub(super) async fn gives_as_manager(
        &self,
        c: &mut PgConnection,
        r: &AccessRequest,
    ) -> Result<bool, ApiError> {
        let (Some(me), Some(user)) = (self.caller.user, r.user_key) else {
            return Ok(false);
        };
        if user == me
            || r.state != AccessRequestState::Open
            || r.needs_code
            || !self.reports.contains(&user)
        {
            return Ok(false);
        }
        if let Some(asked) = &r.server {
            let (Some(id), Some(who)) = (asked.id, r.asked_for()) else {
                return Ok(false);
            };
            let server = mcp_servers::load_server(c, id, false).await?;
            return mcp_servers::has_what_it_opens(
                c,
                &self.source,
                self.caller.org_id,
                &server,
                me,
                who,
                asked.risk_max,
            )
            .await;
        }
        let Some((project, environment)) = r.place() else {
            return Ok(false);
        };
        let facts = still_there(c, r).await?;
        if facts.len() != r.items.len() || facts.iter().any(|f| f.restricted || f.production) {
            return Ok(false);
        }
        if facts.is_empty() {
            let restricted: bool = sql::query_scalar(
                "SELECT restricted OR EXISTS (SELECT 1 FROM secrets s WHERE s.environment_id = e.id AND s.restricted) \
                 FROM environments e WHERE e.id = $1",
            )
            .bind(environment)
            .fetch_one(&mut *c)
            .await?;
            if restricted {
                return Ok(false);
            }
        }
        let access = Access::for_caller(self.source.clone(), self.caller);
        let mut lasting = Self {
            caller: self.caller,
            reach: access.lasting_reach(c).await?,
            production: BTreeMap::new(),
            stewards: Vec::new(),
            reports: Vec::new(),
            source: self.source.clone(),
        };
        lasting
            .has(c, project, environment, &facts, r.can_change)
            .await
    }

    /// The requests that wait for them as a manager.
    pub(super) async fn waits_as_manager(
        &self,
        c: &mut PgConnection,
    ) -> Result<Vec<Uuid>, ApiError> {
        if self.reports.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sql::query(concat!(
            cols!(),
            "WHERE r.state = 'open' AND r.closes_at > now() AND r.user_id = ANY($1) ORDER BY r.id DESC LIMIT $2"
        ))
        .bind(&self.reports)
        .bind(MAX_OF_REPORTS)
        .fetch_all(&mut *c)
        .await?;
        let mut out = Vec::new();
        for row in &rows {
            let r = from_row(row)?;
            if self.gives_as_manager(c, &r).await? {
                out.push(r.id);
            }
        }
        Ok(out)
    }

    /// Whether they have what their agent asks for, so their own yes is enough. For an MCP server: whether they could
    /// open it to the agent by hand.
    async fn has_all_of(
        &mut self,
        c: &mut PgConnection,
        r: &AccessRequest,
    ) -> Result<bool, ApiError> {
        if let Some(server) = &r.server {
            return Ok(server.id.is_some_and(|s| self.opens_for_own(s)));
        }
        let Some((project, environment)) = r.place() else {
            return Ok(false);
        };
        let facts = still_there(c, r).await?;
        Ok(facts.len() == r.items.len()
            && self
                .has(c, project, environment, &facts, r.can_change)
                .await?)
    }

    /// Whether a yes would open an MCP server to an agent the caller stands behind, which `mcp.rules` alone does not
    /// allow: as when they add a rule by hand. An agent of their own as a user is `mine`, and never comes here.
    async fn gives_to_own(
        &self,
        c: &mut PgConnection,
        r: &AccessRequest,
    ) -> Result<bool, ApiError> {
        let (Some(server), Some(agent)) = (r.server.as_ref().and_then(|s| s.id), r.agent_id) else {
            return Ok(false);
        };
        if self.opens_for_own(server) {
            return Ok(false);
        }
        let people = agent_rights::agent_people(c, agent).await?;
        Ok(people.is_none_or(|p| {
            self.caller.user.is_some_and(|me| p.includes(me))
                || (p.person.is_none() && self.caller.has(Permission::AgentsManage))
        }))
    }

    /// Fills in what a yes would open on the MCP server, while the request waits, and answers whether that is anything.
    async fn count_tools(
        &self,
        c: &mut PgConnection,
        r: &mut AccessRequest,
    ) -> Result<bool, ApiError> {
        let who = r.asked_for();
        let Some(asked) = r.server.as_mut().filter(|_| r.state.waits()) else {
            return Ok(true);
        };
        let (Some(id), Some(who)) = (asked.id, who) else {
            return Ok(false);
        };
        let server = mcp_servers::load_server(c, id, false).await?;
        let would = mcp_servers::would_open(
            c,
            &self.source,
            self.caller.org_id,
            &server,
            who,
            asked.risk_max,
        )
        .await?;
        asked.opens = Some(would.opens);
        asked.stays_closed = Some(would.closed);
        Ok(would.opens > 0)
    }

    /// Fills in what the caller may do with the request.
    pub(super) async fn stand(
        &mut self,
        c: &mut PgConnection,
        r: &mut AccessRequest,
    ) -> Result<(), ApiError> {
        let mine = self.caller.user.is_some() && self.caller.user == r.user_key;
        let gives_any = !mine && self.may_give(r);
        r.as_manager = !gives_any && self.gives_as_manager(c, r).await?;
        let answers = gives_any || r.as_manager;
        let own_agent = mine && r.agent_id.is_some();
        // Asked only of what waits for them: a decided request needs no look at their access.
        let has = own_agent && r.state.waits() && self.has_all_of(c, r).await?;
        // A yes that would open nothing is no answer to an agent that waits for it.
        let gives = self.count_tools(c, r).await?;
        let open = r.state == AccessRequestState::Open;
        let draft = r.state == AccessRequestState::Draft;
        let active = r.state == AccessRequestState::Active;
        let to_own = answers && open && self.gives_to_own(c, r).await?;
        r.can_approve = gives && (has || (answers && open && !to_own));
        r.can_deny = (own_agent && draft) || (answers && open);
        r.can_send = gives && own_agent && draft && !has;
        r.can_withdraw = mine && r.state.waits();
        r.can_extend = mine && active;
        r.can_end = active
            && (mine
                || gives_any
                || (self.caller.user.is_some() && r.decided_by_key == self.caller.user)
                || (r.agent_id.is_some() && self.caller.has(Permission::AgentsStop)));
        Ok(())
    }

    /// Whether the caller sees the request: it is theirs, they answered it, they may give access in its project, it waits
    /// for them as a manager, or it gave an agent access and they may stop agents. An agent's request that its user has not sent is between those two.
    pub(super) fn sees(&self, r: &AccessRequest) -> bool {
        let me = self.caller.user;
        (me.is_some() && (r.user_key == me || r.decided_by_key == me))
            || r.as_manager
            || (r.state != AccessRequestState::Draft && self.may_give(r))
            || (matches!(
                r.state,
                AccessRequestState::Active | AccessRequestState::Ended
            ) && r.agent_id.is_some()
                && self.caller.has(Permission::AgentsStop))
    }
}

/// The facts of the request's secrets that still exist where they were asked for.
pub(super) async fn still_there(
    c: &mut PgConnection,
    r: &AccessRequest,
) -> Result<Vec<SecretFacts>, ApiError> {
    let Some((project, environment)) = r.place() else {
        return Ok(Vec::new());
    };
    let ids: Vec<Uuid> = r.items.iter().map(|s| s.id).collect();
    Ok(facts_of(c, project, environment, &ids)
        .await?
        .into_iter()
        .map(|(f, _)| f)
        .collect())
}
