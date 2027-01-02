//! The MCP server that the agent sees: each method, answered from the upstream servers.

use super::*;

impl ServerHandler for UpstreamMcp {
    fn get_info(&self) -> ServerConfig {
        // Resources only for skills' files: `resources/list` stays empty, so no other upstream resource is exposed.
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .enable_skills()
                .build(),
        )
        .with_server_info(rmcp::model::Implementation::new(
            "locksmith-smith-mcp",
            env!("CARGO_PKG_VERSION"),
        ))
        .with_instructions(
            "Locksmith gateway proxy for an upstream MCP server. The upstream credential stays in the gateway.",
        )
    }

    async fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<InitializeResult, McpError> {
        Self::agent(&context)?;
        context.peer.set_peer_info(request.clone());
        self.negotiate_initialize(&request)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let agent = Self::agent(&context)?;
        // A blocked agent stays connected but reaches nothing upstream, not even the tool list.
        if blocked(&context).is_some() {
            return Ok(ListToolsResult::default());
        }
        let sign_in = match self.sign_in(agent).await {
            Ok(s) => s,
            Err(Gap::NotConnected | Gap::NeedsSignIn) => return Ok(connect_tools()),
            // Nothing its user could do about it.
            Err(Gap::NoUser) => return Ok(ListToolsResult::default()),
            Err(gap) => return Err(self.gap_error(gap)),
        };
        let catalogue = match self.catalogue(agent, sign_in.as_ref()).await {
            Ok(c) => c,
            Err(hop::HopError::SignInNeeded) => return Ok(connect_tools()),
            Err(e) => return Err(self.hop_error(e)),
        };
        // The upstream's own paging is folded into the catalogue; the agent gets one page.
        let Some(decisions) = self.decisions(agent, &catalogue).await else {
            return Ok(ListToolsResult::default());
        };
        let tools = catalogue
            .tools()
            .iter()
            .filter(|t| {
                decisions
                    .tools
                    .get(t.name.as_ref())
                    .is_some_and(|v| v.decision != ToolDecision::Hide)
            })
            .cloned()
            .collect();
        Ok(ListToolsResult {
            tools,
            ..ListToolsResult::default()
        })
    }

    async fn list_skills(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListSkillsResult, McpError> {
        let agent = Self::agent(&context)?;
        if blocked(&context).is_some() {
            return Ok(ListSkillsResult::default());
        }
        let sign_in = match self.sign_in(agent).await {
            Ok(s) => s,
            // The one tool listed says what to do.
            Err(Gap::Unavailable) => return Err(self.gap_error(Gap::Unavailable)),
            Err(_) => return Ok(ListSkillsResult::default()),
        };
        let (skills, _) = self.allowed_skills(agent, sign_in.as_ref()).await?;
        Ok(ListSkillsResult {
            skills,
            ..ListSkillsResult::default()
        })
    }

    async fn get_skill(
        &self,
        request: GetSkillRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<GetSkillResult, McpError> {
        let agent = Self::agent(&context)?;
        if blocked(&context).is_some() {
            return Err(unknown_skill());
        }
        let audit = CallAudit::new(&self.relay, agent, &self.upstream.name);
        let sign_in = self.sign_in(agent).await.map_err(|g| self.gap_error(g))?;
        let (allowed, decisions) = self.allowed_skills(agent, sign_in.as_ref()).await?;
        let name = rmcp::model::skill_name_from_uri(&request.uri)
            .map(|n| format!("{}{n}", skills::PREFIX))
            .unwrap_or_else(|| "unknown".to_owned());
        let Some(skill) = allowed.into_iter().find(|s| s.uri == request.uri) else {
            audit
                .skill(
                    McpUpstreamPhase::SkillLoad,
                    &name,
                    Some(Self::skill_refusal(&decisions, &name)),
                )
                .await;
            return Err(unknown_skill());
        };
        audit.skill(McpUpstreamPhase::SkillLoad, &name, None).await;
        // Each agent's rules decide what it sees, so a client keeps the answer for this user only.
        Ok(GetSkillResult::new(skill).with_cache_scope(rmcp::model::CacheScope::Private))
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        Self::agent(&context)?;
        Ok(ListResourcesResult::default())
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::ReadResourceResponse, McpError> {
        let agent = Self::agent(&context)?;
        if blocked(&context).is_some() {
            return Err(unknown_skill());
        }
        let audit = CallAudit::new(&self.relay, agent, &self.upstream.name);
        let sign_in = self.sign_in(agent).await.map_err(|g| self.gap_error(g))?;
        let (allowed, decisions) = self.allowed_skills(agent, sign_in.as_ref()).await?;
        let name = rmcp::model::skill_name_from_uri(&request.uri)
            .map(|n| format!("{}{n}", skills::PREFIX))
            .unwrap_or_else(|| "unknown".to_owned());
        let Some((skill, expected)) = skills::file(&allowed, &request.uri) else {
            let reason = match decisions.tools.get(&name) {
                Some(v) if v.decision == ToolDecision::Allow => {
                    McpUpstreamReason::Skill(skills::SkillError::Unknown)
                }
                _ => Self::skill_refusal(&decisions, &name),
            };
            audit
                .skill(McpUpstreamPhase::SkillFileRead, &name, Some(reason))
                .await;
            return Err(unknown_skill());
        };
        // A file is in its skill's own folder, so the skill that serves it names it in the audit log.
        let name = skills::entry_name(skill);
        let answer = match hop::read_skill_file(
            &self.deps(sign_in.as_ref()),
            &self.upstream,
            agent,
            &request.uri,
        )
        .await
        {
            Ok(a) => a,
            Err(e) => {
                audit
                    .skill(
                        McpUpstreamPhase::SkillFileRead,
                        &name,
                        Some(McpUpstreamReason::Hop(e)),
                    )
                    .await;
                self.link_failed(agent, e).await;
                return Err(self.hop_error(e));
            }
        };
        if let Err(e) = skills::check(&answer, &request.uri, expected) {
            audit
                .skill(
                    McpUpstreamPhase::SkillFileRead,
                    &name,
                    Some(McpUpstreamReason::Skill(e)),
                )
                .await;
            return Err(McpError::invalid_params(e.slug(), None));
        }
        audit
            .skill(McpUpstreamPhase::SkillFileRead, &name, None)
            .await;
        Ok(answer.into())
    }

    async fn call_tool(
        &self,
        mut request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let agent = session::of_call(Self::agent(&context)?, &context.meta);
        if request.name == session::HOOK_TOOL {
            return Ok(session::hook_said(&self.relay, &agent, &request)
                .await
                .into());
        }
        self.relay.auth().touch(&agent, "mcp", "agent");
        if let Some(block) = blocked(&context) {
            return Ok(crate::mcp_tools::blocked_result(block).into());
        }
        let audit = CallAudit::new(&self.relay, agent, &self.upstream.name);
        // What the agent's client can show its user: nothing for a client before 2026-07-28 (an `input_required`
        // cannot reach it), else what it declared on this request.
        let client = client_modes(&context);
        let args = args_sha256(request.arguments.as_ref());
        // A retry with answers: the state must be ours, for this agent, server, tool and arguments.
        let state = match request.request_state.take() {
            None => None,
            Some(text) => {
                let (org, agent_id) = (agent.org_id.to_string(), agent.agent_id.to_string());
                let binding = elicit::Binding {
                    org: &org,
                    agent: &agent_id,
                    upstream: &self.upstream.name,
                    tool: &request.name,
                    args: &args,
                };
                match self
                    .elicit
                    .sealer
                    .open(&text, binding, OffsetDateTime::now_utc())
                {
                    Ok(s) => Some(s),
                    Err(e) => {
                        let tool = if ls_mcp_server::upstream::valid_tool_name(&request.name) {
                            request.name.to_string()
                        } else {
                            UNKNOWN_TOOL.to_owned()
                        };
                        audit
                            .input(
                                McpUpstreamPhase::InputAnswered,
                                &tool,
                                McpInputDetail::default(),
                                Some(e),
                            )
                            .await;
                        return Err(input_error(e));
                    }
                }
            }
        };
        let answers = request.input_responses.take();
        let sign_in = match self.sign_in(agent).await {
            Ok(s) => s,
            Err(gap) => {
                return self
                    .no_account(
                        agent,
                        &audit,
                        &request.name,
                        &args,
                        client,
                        state.as_ref(),
                        gap,
                    )
                    .await;
            }
        };
        let catalogue = match self.catalogue(agent, sign_in.as_ref()).await {
            Ok(c) => c,
            Err(hop::HopError::SignInNeeded) => {
                let gap = Gap::NeedsSignIn;
                return self
                    .no_account(
                        agent,
                        &audit,
                        &request.name,
                        &args,
                        client,
                        state.as_ref(),
                        gap,
                    )
                    .await;
            }
            Err(e) => {
                audit
                    .refused(
                        UNKNOWN_TOOL,
                        ToolDecision::Hide,
                        McpUpstreamReason::CatalogueUnavailable,
                    )
                    .await;
                return Err(self.hop_error(e));
            }
        };
        if !catalogue.contains(&request.name) {
            // The agent's text is never recorded: a name outside the catalogue is `unknown`.
            audit
                .refused(
                    UNKNOWN_TOOL,
                    ToolDecision::Hide,
                    McpUpstreamReason::UnknownTool,
                )
                .await;
            return Err(unknown_tool());
        }
        // In the catalogue, so it passed the tool-name rule.
        let tool = request.name.to_string();
        // The answers are checked against the questions before anything else is decided.
        if let Some(state) = &state {
            let detail = McpInputDetail {
                round: state.round,
                ..McpInputDetail::default()
            };
            let checked = elicit::check_answers(answers.as_ref(), &state.asked, |_| false);
            match checked {
                Ok(summary) => {
                    let detail = McpInputDetail {
                        action: Some(summary.action()),
                        ..detail
                    };
                    audit
                        .input(McpUpstreamPhase::InputAnswered, &tool, detail, None)
                        .await;
                }
                Err(e) => {
                    audit
                        .input(McpUpstreamPhase::InputAnswered, &tool, detail, Some(e))
                        .await;
                    return Err(input_error(e));
                }
            }
        }
        // The rules run again on every round: an admin may have changed them since the last one.
        let Some(decisions) = self.decisions(agent, &catalogue).await else {
            audit
                .refused(
                    &tool,
                    ToolDecision::Hide,
                    McpUpstreamReason::PolicyUnavailable,
                )
                .await;
            return Err(McpError::internal_error("policy_unavailable", None));
        };
        let verdict = decisions.tools.get(request.name.as_ref());
        let rule = verdict.and_then(|v| v.rule_id.clone());
        // The rule that decided the call goes on every event of it (an id, else nothing).
        let audit = audit.with_rule(rule.as_deref().and_then(|id| id.parse::<Uuid>().ok()));
        // Every round asks again: a sealed state is never proof of an approval, since it could be sent back while
        // it lasts. A tool approved for a while passes each round; an approval of one call is spent by the first.
        match verdict.map(|v| v.decision) {
            Some(ToolDecision::Allow) => {}
            Some(ToolDecision::Deny) => {
                audit
                    .refused(&tool, ToolDecision::Deny, McpUpstreamReason::Deny)
                    .await;
                return Err(tool_denied());
            }
            Some(ToolDecision::Hold) => {
                // Refused now unless a person already approved it: the call is never parked waiting.
                let query = HeldQuery {
                    org: agent.org_id.to_string(),
                    agent: agent.agent_id.to_string(),
                    upstream: self.upstream.name.clone(),
                    tool: tool.clone(),
                    args_sha256: args.clone(),
                    args_preview: args_preview(request.arguments.as_ref()),
                };
                let refusal = match self.policy.held_call(&query).await {
                    Ok(HeldAnswer::Pass) => None,
                    Ok(HeldAnswer::Waiting(id)) => {
                        // A client that opens links gets one to the request, once: coming back while it still
                        // waits gets the plain answer, not the same link again.
                        let asked_already = state.as_ref().is_some_and(|s| {
                            matches!(s.own, Some(elicit::OwnAsk::Approval { .. }))
                        });
                        if !asked_already
                            && let Some(link) =
                                self.approval_link(agent, &tool, &args, client, id.as_deref())
                        {
                            audit
                                .refused(&tool, ToolDecision::Hold, McpUpstreamReason::Hold)
                                .await;
                            return Ok(CallToolResponse::InputRequired(link));
                        }
                        Some(approval_pending(id))
                    }
                    Ok(HeldAnswer::Denied(id)) => Some(approval_denied(id)),
                    Ok(HeldAnswer::NoApprover) => Some(approval_refused(
                        "This tool needs a person's approval, and this agent has no person to ask for it (no one \
                         signed it in), so the call was not run. An owner or admin can change the tool's rule.",
                    )),
                    Ok(HeldAnswer::Busy) => Some(approval_refused(
                        "This tool needs a person's approval, and this agent already has too many calls waiting \
                         for one, so the call was not run. Try again once some are decided.",
                    )),
                    Ok(HeldAnswer::Hidden) => {
                        audit
                            .refused(&tool, ToolDecision::Hide, McpUpstreamReason::Hide)
                            .await;
                        return Err(unknown_tool());
                    }
                    // Fail closed: no answer is no approval.
                    Err(_) => Some(approval_unavailable()),
                };
                if let Some(refusal) = refusal {
                    audit
                        .refused(&tool, ToolDecision::Hold, McpUpstreamReason::Hold)
                        .await;
                    return Err(refusal);
                }
            }
            Some(ToolDecision::Hide) | None => {
                audit
                    .refused(&tool, ToolDecision::Hide, McpUpstreamReason::Hide)
                    .await;
                return Err(unknown_tool());
            }
        }
        // A hold that stops the relay (a reached quota) refuses before the key is used, on every round.
        self.relay
            .auth()
            .check_relay()
            .await
            .map_err(|e| McpError::invalid_request(e.as_str(), None))?;
        // The upstream's own round: its state and the user's answers go back unchanged. The gateway's own question
        // (a link) is not the upstream's: the call starts over.
        let (round, asked_total) = match &state {
            Some(s) if s.own.is_none() => {
                request.request_state = s.upstream_state.clone();
                request.input_responses = answers;
                (s.round + 1, s.asked_total)
            }
            _ => (1, 0),
        };
        let modes = if round > elicit::MAX_ROUNDS {
            elicit::Modes::default()
        } else {
            client.narrowed(&self.upstream.user_input)
        };
        // The pending event first: without it nothing is forwarded.
        let attempt = audit.begin(&tool).await?;
        let result = hop::call_tool(
            &self.deps(sign_in.as_ref()),
            &self.upstream,
            agent,
            request,
            modes,
        )
        .await;
        audit
            .finish(&tool, attempt, result.as_ref().map(|_| ()).map_err(|e| *e))
            .await;
        match &result {
            Ok(_) => self.link(agent, None).await,
            Err(e) => self.link_failed(agent, *e).await,
        }
        let outcome = match result {
            Ok(o) => o,
            Err(hop::HopError::SecretUnavailable) => {
                let asked_already = state
                    .as_ref()
                    .is_some_and(|s| matches!(s.own, Some(elicit::OwnAsk::Credential)));
                if !asked_already
                    && let Some(link) = self.credential_link(agent, &tool, &args, client)
                {
                    return Ok(CallToolResponse::InputRequired(link));
                }
                return Err(self.hop_error(hop::HopError::SecretUnavailable));
            }
            Err(e) => return Err(self.hop_error(e)),
        };
        let questions = match outcome {
            hop::CallOutcome::Complete(r) => return Ok(CallToolResponse::Complete(r)),
            hop::CallOutcome::InputRequired(q) => q,
        };
        // Questions for the user: screened, then relayed with the gateway's sealed state.
        let screened = elicit::screen(&questions, modes, &self.upstream.user_input, asked_total);
        let (asked, summary) = match screened {
            Ok(s) => s,
            Err(e) => {
                let detail = McpInputDetail {
                    round,
                    ..McpInputDetail::default()
                };
                audit
                    .input(McpUpstreamPhase::InputRequired, &tool, detail, Some(e))
                    .await;
                return Err(input_error(e));
            }
        };
        let detail = McpInputDetail {
            round,
            forms: summary.forms,
            links: summary.links,
            fields: summary.fields,
            link_host: summary.link_hosts.first().cloned(),
            action: None,
        };
        let next = elicit::State {
            org: agent.org_id.to_string(),
            agent: agent.agent_id.to_string(),
            upstream: self.upstream.name.clone(),
            tool: tool.clone(),
            args,
            rule,
            round,
            asked_total: asked_total + asked.len() as u32,
            asked,
            upstream_state: questions.request_state.clone(),
            own: None,
            expires: elicit::expiry(OffsetDateTime::now_utc()),
        };
        let relayed = self
            .elicit
            .sealer
            .seal(&next)
            .ok_or(elicit::ElicitError::TooLarge)
            .and_then(|sealed| elicit::rewrap(questions, sealed));
        match relayed {
            Ok(r) => {
                audit
                    .input(McpUpstreamPhase::InputRequired, &tool, detail, None)
                    .await;
                Ok(CallToolResponse::InputRequired(r))
            }
            Err(e) => {
                audit
                    .input(McpUpstreamPhase::InputRequired, &tool, detail, Some(e))
                    .await;
                Err(input_error(e))
            }
        }
    }
}
