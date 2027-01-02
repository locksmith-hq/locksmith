//! Calls to the workspace's MCP servers, and the clients that made them.

use super::*;

/// Which of the two upstream-call ledger events a request appends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpUpstreamPhase {
    /// `mcp.upstream_call`: before forwarding (`pending`), or alone when refused (`denied`).
    Call,
    /// `mcp.upstream_outcome`: how a forwarded call ended (`ok` or `error`); needs `attempt_id`.
    Outcome,
    /// `mcp.input_required`: the upstream asked the agent's user a question, relayed (`ok`) or refused (`denied`
    /// with an `input_*` reason); needs `input`.
    InputRequired,
    /// `mcp.input_answered`: the agent's client came back with answers, taken (`ok`, with `input.action`) or
    /// refused (`denied` with an `input_*` reason); needs `input`.
    InputAnswered,
    /// `mcp.skill_load`: an agent loaded a skill (`tool` is `skill.<name>`): `ok`, or `denied` (hide, deny,
    /// unknown_tool).
    SkillLoad,
    /// `mcp.skill_file_read`: an agent read a skill's file: `ok`, `denied` (a refusal or a `skill_*` reason), or
    /// `error` with a failure reason.
    SkillFileRead,
}

/// The decision the gateway's tool policy took for an upstream call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpUpstreamDecision {
    Allow,
    Hide,
    Deny,
    Hold,
}

/// How an upstream call stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpUpstreamOutcome {
    Pending,
    Ok,
    Denied,
    Error,
}

/// Why an upstream call was refused or failed: a closed set of static codes. The first group is
/// a refusal (phase `call`, outcome `denied`); the rest is a failure after the call was forwarded
/// (phase `outcome`, outcome `error`; the gateway's hop error slugs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpUpstreamReason {
    /// The policy decided `hide` for the tool.
    Hide,
    /// The policy decided `deny` for the tool.
    Deny,
    /// The policy decided `hold` for the tool (no approver yet).
    Hold,
    /// The tool is not in the upstream's catalogue (the agent sees the same error as `hide`).
    UnknownTool,
    /// The tool policy could not decide (fail closed).
    PolicyUnavailable,
    /// The upstream's catalogue could not be fetched.
    CatalogueUnavailable,
    Denied,
    DeniedAddress,
    UpstreamUnreachable,
    SecretUnavailable,
    SecretUnusable,
    /// The credential's value is too short for the gateway to find in an answer.
    SecretTooShort,
    UpstreamError,
    UpstreamUnsupported,
    /// The upstream refused the credential (HTTP 401 or 403).
    UpstreamUnauthorized,
    /// The upstream wants an OAuth sign-in, which the gateway does not drive.
    UpstreamOauthRequired,
    UpstreamTimeout,
    /// The upstream, or the proxy in front of it, answered HTTP 499 or above.
    UpstreamUnavailable,
    RedactionFailed,
    Internal,
    /// A question the gateway does not relay (not an elicitation, or malformed).
    InputRequestUnsupported,
    /// A question in a mode the client did not declare, or links the server's settings do not allow.
    InputModeNotAllowed,
    /// A form that asks for a credential or card data.
    InputAsksForSecret,
    /// A link that is not https, holds credentials, or leads to a host the settings do not allow.
    InputLinkRefused,
    /// Over the limits on questions, rounds, fields or size.
    InputTooLarge,
    /// The sealed state the client sent back is missing, expired, forged or for another call.
    InputStateInvalid,
    /// Answers that do not fit the questions asked.
    InputAnswerInvalid,
    /// An answer that holds the server's stored credential.
    InputAnswerHoldsSecret,
    /// A skill file no allowed skill names.
    SkillUnknown,
    /// A skill file that is not the size or digest its skill's list says.
    SkillChanged,
    /// A skill or file over the limits.
    SkillTooLarge,
    /// A skill file that holds the server's stored credential: withheld whole.
    SkillContainsSecret,
}

impl McpUpstreamReason {
    fn code(self) -> Code {
        match self {
            Self::Hide => Code::new("hide"),
            Self::Deny => Code::new("deny"),
            Self::Hold => Code::new("hold"),
            Self::UnknownTool => Code::new("unknown_tool"),
            Self::PolicyUnavailable => Code::new("policy_unavailable"),
            Self::CatalogueUnavailable => Code::new("catalogue_unavailable"),
            Self::Denied => Code::new("denied"),
            Self::DeniedAddress => Code::new("denied_address"),
            Self::UpstreamUnreachable => Code::new("upstream_unreachable"),
            Self::SecretUnavailable => Code::new("secret_unavailable"),
            Self::SecretUnusable => Code::new("secret_unusable"),
            Self::SecretTooShort => Code::new("secret_too_short"),
            Self::UpstreamError => Code::new("upstream_error"),
            Self::UpstreamUnsupported => Code::new("upstream_unsupported"),
            Self::UpstreamUnauthorized => Code::new("upstream_unauthorized"),
            Self::UpstreamOauthRequired => Code::new("upstream_oauth_required"),
            Self::UpstreamTimeout => Code::new("upstream_timeout"),
            Self::UpstreamUnavailable => Code::new("upstream_unavailable"),
            Self::RedactionFailed => Code::new("redaction_failed"),
            Self::Internal => Code::new("internal"),
            Self::InputRequestUnsupported => Code::new("input_request_unsupported"),
            Self::InputModeNotAllowed => Code::new("input_mode_not_allowed"),
            Self::InputAsksForSecret => Code::new("input_asks_for_secret"),
            Self::InputLinkRefused => Code::new("input_link_refused"),
            Self::InputTooLarge => Code::new("input_too_large"),
            Self::InputStateInvalid => Code::new("input_state_invalid"),
            Self::InputAnswerInvalid => Code::new("input_answer_invalid"),
            Self::InputAnswerHoldsSecret => Code::new("input_answer_holds_secret"),
            Self::SkillUnknown => Code::new("skill_unknown"),
            Self::SkillChanged => Code::new("skill_changed"),
            Self::SkillTooLarge => Code::new("skill_too_large"),
            Self::SkillContainsSecret => Code::new("skill_contains_secret"),
        }
    }

    /// A reason for refusing a skill or one of its files.
    fn is_skill(self) -> bool {
        matches!(
            self,
            Self::SkillUnknown
                | Self::SkillChanged
                | Self::SkillTooLarge
                | Self::SkillContainsSecret
        )
    }

    /// A reason for refusing a relayed question or its answers. `input_answer_holds_secret` is also a failure
    /// after forwarding: the gateway's hop refuses such answers before the upstream sees them.
    fn is_input(self) -> bool {
        matches!(
            self,
            Self::InputRequestUnsupported
                | Self::InputModeNotAllowed
                | Self::InputAsksForSecret
                | Self::InputLinkRefused
                | Self::InputTooLarge
                | Self::InputStateInvalid
                | Self::InputAnswerInvalid
                | Self::InputAnswerHoldsSecret
        )
    }

    /// A reason for a refusal (`denied`), as against a failure after forwarding (`error`).
    fn is_refusal(self) -> bool {
        matches!(
            self,
            Self::Hide
                | Self::Deny
                | Self::Hold
                | Self::UnknownTool
                | Self::PolicyUnavailable
                | Self::CatalogueUnavailable
        )
    }

    /// The decision a `hide`, `deny` or `hold` reason names, if it is one of the three.
    fn decision(self) -> Option<McpUpstreamDecision> {
        match self {
            Self::Hide => Some(McpUpstreamDecision::Hide),
            Self::Deny => Some(McpUpstreamDecision::Deny),
            Self::Hold => Some(McpUpstreamDecision::Hold),
            _ => None,
        }
    }
}

impl McpUpstreamDecision {
    fn code(self) -> Code {
        match self {
            Self::Allow => Code::new("allow"),
            Self::Hide => Code::new("hide"),
            Self::Deny => Code::new("deny"),
            Self::Hold => Code::new("hold"),
        }
    }
}

/// One MCP upstream proxy call, as the gateway records it. There is no field for arguments, a
/// result or the upstream credential.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewMcpUpstreamCall {
    pub phase: McpUpstreamPhase,
    /// The agent whose verified token made the call (the event's actor).
    pub agent_id: Uuid,
    /// The upstream's configured name.
    #[schema(min_length = 1, max_length = 32, pattern = "^[a-z0-9-]+$")]
    pub upstream: String,
    /// The tool name from the upstream catalogue; recorded only when it passes the MCP tool-name
    /// rule (`[A-Za-z0-9_.-]{1,128}`), else `unknown`. The gateway sends `unknown` for a name
    /// outside the catalogue.
    #[schema(max_length = 200)]
    pub tool: String,
    pub decision: McpUpstreamDecision,
    pub outcome: McpUpstreamOutcome,
    /// Why a call was `denied` or `error`.
    pub reason: Option<McpUpstreamReason>,
    /// Links an `outcome` event to its `call` event; required with phase `outcome`, refused with
    /// phase `call`.
    pub attempt_id: Option<Uuid>,
    /// The verified agent token's `jti`. This and the two below say which session the event is
    /// tagged with (`session_id`). The ledger gets the session's id only.
    pub token_jti: Option<Uuid>,
    /// The agent's own id of the conversation, when the call said it.
    #[schema(max_length = 200)]
    pub conversation: Option<String>,
    /// The agent's id of the call, when the call said that alone.
    #[schema(max_length = 200)]
    pub call_id: Option<String>,
    /// The MCP access rule that decided the call, when an org server's rules did.
    #[serde(default)]
    pub rule_id: Option<Uuid>,
    /// What a relayed question held, or what the user did with it: counts and a host only, never the words or
    /// the answers. Required with the two input phases, refused with the others.
    #[serde(default)]
    pub input: Option<McpInputDetail>,
}

/// Counts of a relayed MCP question, as the gateway records them.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpInputDetail {
    /// The round of the call, from 1.
    #[schema(minimum = 1, maximum = 64)]
    pub round: u32,
    #[schema(maximum = 64)]
    pub forms: u32,
    #[schema(maximum = 64)]
    pub links: u32,
    #[schema(maximum = 1024)]
    pub fields: u32,
    /// The host of the first link (a DNS name or address).
    #[serde(default)]
    #[schema(max_length = 253)]
    pub link_host: Option<String>,
    /// On `input_answered` only: what the user did.
    #[serde(default)]
    pub action: Option<McpInputAction>,
}

/// What the user did with a relayed question.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpInputAction {
    Accept,
    Decline,
    Cancel,
}

impl McpInputAction {
    fn code(self) -> Code {
        match self {
            Self::Accept => Code::new("accept"),
            Self::Decline => Code::new("decline"),
            Self::Cancel => Code::new("cancel"),
        }
    }
}

/// Whether `host` is a plain host name or address as a URL parser gives it: lowercase letters, digits, `.`, `-`,
/// and `:`/`[`/`]` for IPv6, at most 253 bytes.
fn valid_host(host: &str) -> bool {
    (1..=253).contains(&host.len())
        && host.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'-' | b':' | b'[' | b']')
        })
}

/// Whether `name` is a configured upstream name: `[a-z0-9-]{1,32}`.
fn valid_upstream_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl NewMcpUpstreamCall {
    /// An agent used the server: a call is about to be sent, or a skill was served. Refusals and outcomes are not a
    /// new use.
    fn uses_server(&self) -> bool {
        matches!(
            (self.phase, self.outcome),
            (McpUpstreamPhase::Call, McpUpstreamOutcome::Pending)
                | (
                    McpUpstreamPhase::SkillLoad | McpUpstreamPhase::SkillFileRead,
                    McpUpstreamOutcome::Ok
                )
        )
    }

    /// The ledger event and, for an outcome, the attempt it is idempotent on; or a `400` when the
    /// fields do not fit together. The only caller text that reaches the event is `upstream`
    /// (pattern-checked) and `tool` (tool-name rule).
    pub(super) fn into_event(self, org_id: Uuid) -> Result<(Event, Option<Uuid>), ApiError> {
        if !valid_upstream_name(&self.upstream) {
            return Err(ApiError::validation(
                "`upstream` must match `[a-z0-9-]{1,32}`",
            ));
        }
        let fits = match (self.phase, self.outcome) {
            // Before forwarding: an allowed call, no reason, no attempt.
            (McpUpstreamPhase::Call, McpUpstreamOutcome::Pending) => {
                self.decision == McpUpstreamDecision::Allow
                    && self.reason.is_none()
                    && self.attempt_id.is_none()
            }
            // Refused: never `allow`; the reason is a refusal and names the decision when it is
            // one of hide, deny or hold.
            (McpUpstreamPhase::Call, McpUpstreamOutcome::Denied) => {
                self.decision != McpUpstreamDecision::Allow
                    && self.attempt_id.is_none()
                    && self.reason.is_some_and(|r| {
                        r.is_refusal() && r.decision().is_none_or(|d| d == self.decision)
                    })
            }
            (McpUpstreamPhase::Outcome, McpUpstreamOutcome::Ok) => {
                self.decision == McpUpstreamDecision::Allow
                    && self.reason.is_none()
                    && self.attempt_id.is_some()
            }
            (McpUpstreamPhase::Outcome, McpUpstreamOutcome::Error) => {
                self.decision == McpUpstreamDecision::Allow
                    && self.reason.is_some_and(|r| !r.is_refusal())
                    && self.attempt_id.is_some()
            }
            // A relayed question or its answers: taken, or refused for an `input_*` reason.
            (
                McpUpstreamPhase::InputRequired | McpUpstreamPhase::InputAnswered,
                McpUpstreamOutcome::Ok | McpUpstreamOutcome::Denied,
            ) => {
                self.decision == McpUpstreamDecision::Allow
                    && self.attempt_id.is_none()
                    && match self.outcome {
                        McpUpstreamOutcome::Ok => self.reason.is_none(),
                        _ => self.reason.is_some_and(McpUpstreamReason::is_input),
                    }
            }
            // A skill load or file read: taken, refused by the rules or the skill checks, or failed.
            (McpUpstreamPhase::SkillLoad | McpUpstreamPhase::SkillFileRead, outcome) => {
                self.attempt_id.is_none()
                    && match outcome {
                        McpUpstreamOutcome::Ok => {
                            self.decision == McpUpstreamDecision::Allow && self.reason.is_none()
                        }
                        McpUpstreamOutcome::Denied => self.reason.is_some_and(|r| {
                            (r.is_refusal() && r.decision().is_none_or(|d| d == self.decision))
                                || r.is_skill()
                        }),
                        McpUpstreamOutcome::Error => {
                            self.decision == McpUpstreamDecision::Allow
                                && self.reason.is_some_and(|r| {
                                    !r.is_refusal() && !r.is_input() && !r.is_skill()
                                })
                        }
                        McpUpstreamOutcome::Pending => false,
                    }
            }
            _ => false,
        };
        let input_phase = matches!(
            self.phase,
            McpUpstreamPhase::InputRequired | McpUpstreamPhase::InputAnswered
        );
        let input_fits = match &self.input {
            None => !input_phase,
            Some(i) => {
                input_phase
                    && (1..=64).contains(&i.round)
                    && i.forms <= 64
                    && i.links <= 64
                    && i.fields <= 1024
                    && i.link_host.as_deref().is_none_or(valid_host)
                    && (i.action.is_none() || self.phase == McpUpstreamPhase::InputAnswered)
            }
        };
        let fits = fits && input_fits;
        if !fits {
            return Err(ApiError::validation(
                "`phase`, `outcome`, `decision`, `reason` and `attempt_id` do not fit together",
            ));
        }
        // Client text is recorded only as a tool name that passes the MCP rule.
        let tool = if ls_mcp_server::upstream::valid_tool_name(&self.tool) {
            Text::parse(&self.tool).map_err(|_| ApiError::validation("`tool` is not recordable"))?
        } else {
            Text::parse("unknown").map_err(|_| ApiError::new(Kind::Internal, "static text"))?
        };
        let upstream = Text::parse(&self.upstream)
            .map_err(|_| ApiError::validation("`upstream` is not recordable"))?;
        let mut attrs = Attrs::new()
            .text(attr::UPSTREAM, upstream)
            .text(attr::TOOL, tool)
            .code(attr::DECISION, self.decision.code());
        if let Some(r) = self.reason {
            attrs = attrs.code(attr::REASON, r.code());
        }
        if let Some(a) = self.attempt_id {
            attrs = attrs.id(attr::ATTEMPT_ID, a);
        }
        if let Some(r) = self.rule_id {
            attrs = attrs.id(attr::RULE_ID, r);
        }
        if let Some(i) = &self.input {
            attrs = attrs
                .int(attr::ROUND, i64::from(i.round))
                .int(attr::FORMS, i64::from(i.forms))
                .int(attr::LINKS, i64::from(i.links))
                .int(attr::FIELDS, i64::from(i.fields));
            if let Some(h) = &i.link_host {
                let host = Text::parse(h)
                    .map_err(|_| ApiError::validation("`link_host` is not recordable"))?;
                attrs = attrs.text(attr::HOST, host);
            }
            if let Some(a) = i.action {
                attrs = attrs.code(attr::ACTION, a.code());
            }
        }
        let event = Event {
            kind: match self.phase {
                McpUpstreamPhase::Call => kind::MCP_UPSTREAM_CALL,
                McpUpstreamPhase::Outcome => kind::MCP_UPSTREAM_OUTCOME,
                McpUpstreamPhase::InputRequired => kind::MCP_INPUT_REQUIRED,
                McpUpstreamPhase::InputAnswered => kind::MCP_INPUT_ANSWERED,
                McpUpstreamPhase::SkillLoad => kind::MCP_SKILL_LOAD,
                McpUpstreamPhase::SkillFileRead => kind::MCP_SKILL_FILE_READ,
            },
            actor: Actor::Agent(self.agent_id),
            target: Some(Target::Org(org_id)),
            outcome: match self.outcome {
                McpUpstreamOutcome::Pending => outcome::PENDING,
                McpUpstreamOutcome::Ok => outcome::OK,
                McpUpstreamOutcome::Denied => outcome::DENIED,
                McpUpstreamOutcome::Error => outcome::ERROR,
            },
            attrs,
        };
        let once = match self.phase {
            McpUpstreamPhase::Outcome => self.attempt_id,
            _ => None,
        };
        Ok((event, once))
    }
}

#[utoipa::path(
    post,
    path = "/internal/v1/mcp/upstream-calls",
    operation_id = "append_mcp_upstream_call",
    tag = "internal",
    summary = "Append an `mcp.upstream_call` or `mcp.upstream_outcome` event (gateway only)",
    description = "The gateway records every call through its MCP upstream proxy: the agent, the upstream's configured name, the tool (a valid MCP tool name, else `unknown`), the decision and the outcome with a static reason; never arguments, results or the upstream credential. Phase `call` appends `mcp.upstream_call` with outcome `pending` (decision `allow`, before forwarding) or `denied` (a refusal, with a refusal reason). Phase `outcome` appends `mcp.upstream_outcome` with outcome `ok`, or `error` and a failure reason, and needs `attempt_id` (the id of the `pending` event); it is idempotent on it: resending the same outcome returns the stored event with `200`, and a different outcome for the same attempt is a `409`. Unknown fields, and fields that do not fit together, are a `400`.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the event belongs to (the agent token's `org`)"),
    ),
    request_body = NewMcpUpstreamCall,
    responses(
        (status = 200, description = "`mcp.upstream_outcome` already recorded for this `attempt_id` with the same fields; nothing appended", body = AppendedEvent),
        (status = 201, description = "Appended", body = AppendedEvent),
        (status = 409, description = "`mcp.upstream_outcome` already recorded for this `attempt_id` with different fields", body = Problem, content_type = "application/problem+json"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn append_mcp_upstream_call(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<NewMcpUpstreamCall>,
) -> Result<(StatusCode, Json<AppendedEvent>), ApiError> {
    let org_id = org.org_id;
    let (agent_id, said) = (
        input.agent_id,
        Said::of(input.token_jti, &input.conversation, &input.call_id),
    );
    // A skill file withheld because it held the server's credential: its owners and admins are told.
    let withheld = (input.phase == McpUpstreamPhase::SkillFileRead
        && input.reason == Some(McpUpstreamReason::SkillContainsSecret))
    .then(|| input.upstream.clone());
    let used = input.uses_server().then(|| input.upstream.clone());
    let (mut event, attempt_id) = input.into_event(org_id)?;
    let appended = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                tag_event(
                    c,
                    org_id,
                    agent_id,
                    said,
                    Some(SessionUse::mcp()),
                    &mut event,
                )
                .await?;
                // Before the first append: the server's row is always locked before the org's audit head.
                if let Some(slug) = used {
                    mark_mcp_server_used(c, org_id, &slug).await?;
                }
                let alert = match withheld {
                    Some(slug) => crate::audit::claim_skill_alert(c, org_id, &slug).await?,
                    None => None,
                };
                let appended = match attempt_id {
                    Some(a) => crate::audit::append_outcome_once(c, org_id, a, &event).await?,
                    None => {
                        crate::audit::Once::Appended(crate::audit::append(c, org_id, &event).await?)
                    }
                };
                if let Some(server_id) = alert {
                    let told = crate::audit::mcp_server_needs_attention(
                        Actor::Agent(agent_id),
                        org_id,
                        server_id,
                        "skill_withheld",
                    );
                    crate::audit::append(c, org_id, &told).await?;
                }
                Ok::<_, sql::Error>(appended)
            })
        })
        .await
        .map_err(ApiError::from)?;
    let (status, a) = recorded_once(appended)?;
    Ok((
        status,
        Json(AppendedEvent {
            id: a.id,
            seq: a.seq,
        }),
    ))
}

/// Body of `POST /internal/v1/mcp/agent-clients`: the agent that just initialized an MCP session.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewAgentMcpClient {
    /// The agent whose verified token opened the session; also the row's `client_id` and
    /// `principal` (an agent token has no OAuth client id).
    pub agent_id: Uuid,
    /// The client's display name from `initialize`; stored capped at 200 characters.
    #[schema(max_length = 200)]
    pub client_name: String,
    /// `clientInfo.title`, when the client sent one.
    #[serde(default)]
    #[schema(max_length = 200)]
    pub client_title: Option<String>,
    /// `clientInfo.version`.
    #[serde(default)]
    #[schema(max_length = 64)]
    pub client_version: Option<String>,
    /// `clientInfo.websiteUrl`; kept only when it is an https URL.
    #[serde(default)]
    #[schema(max_length = 512)]
    pub client_website: Option<String>,
    /// The protocol version the client asked for.
    #[serde(default)]
    #[schema(max_length = 32)]
    pub protocol_version: Option<String>,
    /// The names of the capabilities the client declared (`roots`, `sampling`, `elicitation`...).
    #[serde(default)]
    #[schema(max_items = 16)]
    pub capabilities: Vec<String>,
    /// The `User-Agent` of the `initialize` request.
    #[serde(default)]
    #[schema(max_length = 512)]
    pub user_agent: Option<String>,
    /// The caller's address as the gateway saw it; dropped unless it is an IP address.
    #[serde(default)]
    #[schema(max_length = 64)]
    pub ip: Option<String>,
}

impl NewAgentMcpClient {
    /// What goes to `agent_profiles`, cleaned (control characters stripped, capped).
    fn seen(&self) -> agent_profile::McpClientSeen {
        use agent_profile::clean;
        let mut capabilities: Vec<String> = self
            .capabilities
            .iter()
            .filter_map(|c| clean(c, 64))
            .take(agent_profile::MAX_CAPABILITIES)
            .collect();
        capabilities.sort();
        capabilities.dedup();
        agent_profile::McpClientSeen {
            name: clean(&self.client_name, 200),
            title: self.client_title.as_deref().and_then(|t| clean(t, 200)),
            version: self.client_version.as_deref().and_then(|v| clean(v, 64)),
            website: self
                .client_website
                .as_deref()
                .and_then(|w| clean(w, 512))
                .filter(|w| w.starts_with("https://") && !w.contains(' ')),
            protocol_version: self.protocol_version.as_deref().and_then(|v| clean(v, 32)),
            capabilities,
            user_agent: self
                .user_agent
                .as_deref()
                .and_then(|u| clean(u, agent_profile::USER_AGENT_MAX)),
            ip: self.ip.as_deref().and_then(agent_profile::ip),
        }
    }
}

/// The agent-layer `mcp_clients` row after the upsert.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentMcpClientState {
    /// Whether an admin has revoked this agent's MCP access.
    pub revoked: bool,
}

#[utoipa::path(
    post,
    path = "/internal/v1/mcp/agent-clients",
    operation_id = "upsert_agent_mcp_client",
    tag = "internal",
    summary = "Record an agent MCP client on initialize (gateway only)",
    description = "Upserts the agent-layer `mcp_clients` row for the agent (`client_id` and `principal` are the agent id): inserted on first sight, name and last-seen time refreshed afterwards. A revoked row stays revoked. The answer says whether it is revoked. The client's `clientInfo`, protocol version, capability names, `User-Agent` and address go to the agent's profile (the Agents page; address and User-Agent shown to admins only). An agent that does not exist in the org is a `404`. Never a token.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
    ),
    request_body = NewAgentMcpClient,
    responses(
        (status = 200, description = "Recorded", body = AgentMcpClientState),
        (status = 404, description = "The agent does not exist in the org", body = Problem, content_type = "application/problem+json"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn upsert_agent_mcp_client(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<NewAgentMcpClient>,
) -> Result<Json<AgentMcpClientState>, ApiError> {
    let org_id = org.org_id;
    let agent_id = input.agent_id;
    let seen = input.seen();
    let name = input.client_name;
    let revoked = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                exists_or_404(
                    &mut *c,
                    sql::query_scalar("SELECT 1 FROM agents WHERE id = $1").bind(agent_id),
                )
                .await?;
                let id = agent_id.to_string();
                let at =
                    mcp_store::upsert_client(&mut *c, org_id, "agent", &id, &id, &name).await?;
                agent_profile::record_mcp_client(c, org_id, agent_id, &seen).await?;
                Ok::<_, ApiError>(at.is_some())
            })
        })
        .await?;
    Ok(Json(AgentMcpClientState { revoked }))
}

/// One agent whose MCP access was revoked.
#[derive(Debug, Serialize, ToSchema)]
pub struct RevokedAgentClient {
    pub agent_id: Uuid,
}

/// The org's agents with revoked MCP access.
#[derive(Debug, Serialize, ToSchema)]
pub struct RevokedAgentClientSet {
    pub items: Vec<RevokedAgentClient>,
}

#[utoipa::path(
    get,
    path = "/internal/v1/mcp/revoked-agent-clients",
    operation_id = "get_internal_revoked_agent_clients",
    tag = "internal",
    summary = "List the agents whose MCP access is revoked (gateway only)",
    description = "The gateway reads this (cached for seconds, failing closed when unreadable) and refuses `/mcp` to every agent listed, on calls and on a fresh `initialize`. Agent ids only.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    responses(
        (status = 200, description = "Agents with a revoked agent-layer client row", body = RevokedAgentClientSet),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn revoked_agent_clients(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
) -> Result<Json<RevokedAgentClientSet>, ApiError> {
    let org_id = org.org_id;
    let items = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let rows = sql::query(
                    "SELECT client_id FROM mcp_clients \
                     WHERE org_id = $1 AND layer = 'agent' AND revoked_at IS NOT NULL \
                     ORDER BY id",
                )
                .bind(org_id)
                .fetch_all(c)
                .await?;
                // A row whose client id is not an agent id cannot name an agent; it is skipped.
                Ok::<_, ApiError>(
                    rows.iter()
                        .filter_map(|r| r.try_get::<String, _>("client_id").ok())
                        .filter_map(|id| id.parse::<Uuid>().ok())
                        .map(|agent_id| RevokedAgentClient { agent_id })
                        .collect::<Vec<_>>(),
                )
            })
        })
        .await?;
    Ok(Json(RevokedAgentClientSet { items }))
}
