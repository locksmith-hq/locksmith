//! Task 2.3 of m2-mcp-gateway: the upstream hop, one fresh rmcp client exchange per agent request
//! (design decisions 2, 3 and 4).
//!
//! Per [`forward`] call, in this order (the relay's steps 4, 5, 7 and 8):
//! 1. egress: the binding's URL is checked against its own origin and the address guard
//!    ([`egress::check`]: resolved once, private and loopback refused unless
//!    `allow_private_hosts`, metadata always), before anything touches the material or the KMS;
//! 2. the client is [`egress::EgressTarget::client`]: pinned to those addresses, no redirects,
//!    no proxy from the environment;
//! 3. the secret version is fetched and unwrapped ([`Decryptor::decrypt`]) and the binding's
//!    `header` rendered from its `template` ([`crate::relay::render`], a sensitive header value
//!    built in a zeroized buffer); the plaintext is dropped (zeroized) right after;
//! 4. an rmcp client ([`HopClient`]) runs over that client: `initialize`, then the one request,
//!    then the session is closed and the transport, which holds the header, is dropped.
//!
//! Only [`Forward`] crosses: `ping`, `tools/list` and `tools/call` (with the `initialize`
//! handshake each exchange opens with). The enum is the allowlist, so any other method has no way
//! to reach the upstream. Requests the upstream sends to the client (sampling, elicitation,
//! roots, anything custom) are answered method-not-found. The only client capability advertised is
//! elicitation, and only the modes the agent's own client declared and the server's settings allow
//! ([`super::elicit::Modes`]); a `tools/call` answered with `input_required` is returned for the
//! gateway to relay (one round, never driven here), and a task is refused. A call that carries the
//! user's answers is refused if any answer holds the stored credential.
//!
//! Nothing from the agent's HTTP request reaches the upstream: the exchange is built from the
//! binding alone, so the agent's `Authorization` and any other header it sent are never copied.
//!
//! Credential header: it always goes through rmcp's `custom_headers`, never `auth_header`. In
//! rmcp 3.11.0 `custom_headers` reserves only `Accept`, `Mcp-Session-Id`, `Last-Event-Id` and
//! `MCP-Protocol-Version` (`transport/common/http_header.rs`), so `Authorization` is accepted
//! there with any scheme (`Bearer`, `token`, ...), no `StreamableHttpClient` wrapper is needed,
//! and the value stays a sensitive `HeaderValue` instead of rmcp's plain `String` token. The
//! `HeaderValue` copies inside rmcp, hyper and rustls are not zeroized (best effort, as the
//! relay).
//!
//! Errors are fixed slugs ([`HopError`]); no upstream error text, URL or value is kept.
//! What comes back is redacted before it is returned ([`redact`], task 2.4).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use ls_envelope::SecretBytes;
use ls_redact::{MIN_ENCODED_LEN, Redactor, Secret};
use reqwest::header::HeaderName;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ClientConfig, ClientRequest,
    ElicitRequestParams, ElicitResult, ElicitationCreateRequestMethod, Implementation,
    InputRequiredResult, ListSkillsResult, ListToolsResult, PaginatedRequestParams,
    ReadResourceRequestParams, ReadResourceResult,
};
// Sampling and roots are deprecated in rmcp (SEP-2577); the gateway only refuses them.
#[expect(deprecated, reason = "refused, never served")]
use rmcp::model::{
    CreateMessageRequestMethod, CreateMessageRequestParams, CreateMessageResult,
    ListRootsRequestMethod, ListRootsResult,
};
use rmcp::service::RequestContext;
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::common::client_side_sse::NeverRetry;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::{ClientHandler, ErrorData as McpError, RoleClient, ServiceError, ServiceExt as _};
use tracing::Instrument as _;
use url::Url;

use crate::auth::AgentIdentity;
use crate::config::{Binding, McpUpstream};
use crate::decrypt::Decryptor;
use crate::egress::{self, EgressError, Resolver};
use crate::mcp_accounts::{Fault, SignIn};

/// Whole exchange with the upstream: connect, handshake, request and answer (design decision 11).
pub const TIMEOUT: Duration = Duration::from_secs(60);
/// Largest upstream JSON body or SSE event read (design decision 11).
pub const MAX_MESSAGE: usize = 1024 * 1024;

/// What the hop needs from the gateway: the decrypt path, the resolver and the connect timeout
/// (the relay's).
pub struct HopDeps<'a> {
    pub decryptor: &'a Decryptor,
    pub resolver: &'a dyn Resolver,
    /// The install's internal hosts ([`crate::internal_hosts`]).
    pub internal_hosts: &'a crate::internal_hosts::InternalHosts,
    pub connect_timeout: Duration,
    /// The agent's account at a server its users sign in to with OAuth ([`McpUpstream::oauth`]).
    pub sign_in: Option<&'a SignIn<'a>>,
}

/// The only requests forwarded to an upstream (design decision 2). Every exchange opens with
/// `initialize`; nothing else can be expressed.
#[derive(Clone)]
pub enum Forward {
    Ping,
    ListTools(Option<PaginatedRequestParams>),
    /// The call, and the elicitation modes the upstream may use for it.
    CallTool(CallToolRequestParams, super::elicit::Modes),
    /// One page of `skills/list` (SEP-2640): asked on MCP 2026-07-28 first.
    ListSkills(Option<PaginatedRequestParams>),
    /// `resources/read` of a skill's file; the answer is checked for the credential, never edited.
    ReadSkillFile(ReadResourceRequestParams),
}

/// The upstream's answer to a [`Forward`], redacted by [`forward`].
#[derive(Debug)]
pub enum Answer {
    Pong,
    Tools(ListToolsResult),
    Call(CallToolResult),
    /// The upstream needs the user's input before the call completes (MCP 2026-07-28).
    InputRequired(InputRequiredResult),
    /// A page of skills; empty when the upstream does not serve skills.
    Skills(ListSkillsResult),
    /// A skill file, exactly as the upstream sent it.
    SkillFile(ReadResourceResult),
}

/// A `tools/call`'s answer: done, or questions for the user.
#[derive(Debug)]
pub enum CallOutcome {
    Complete(CallToolResult),
    InputRequired(InputRequiredResult),
}

/// Why the hop failed. Carries no upstream text, URL or value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HopError {
    /// The URL is not the binding's origin (cannot happen for a validated binding).
    Denied,
    /// The upstream resolves to a private, loopback, link-local or metadata address.
    DeniedAddress,
    /// The host did not resolve, or the connection failed.
    Unreachable,
    /// The secret could not be fetched or unwrapped.
    SecretUnavailable,
    /// The value does not make a valid header.
    SecretUnusable,
    /// The value is too short for its encoded forms to be found in an answer.
    SecretTooShort,
    /// The upstream answered with an error, an unexpected status (a redirect included) or
    /// something that is not the expected MCP message.
    Upstream,
    /// The upstream answered with HTTP 499 or above: the server, or the proxy in front of it, is failing. A tool's
    /// own error comes back with a working status and is [`HopError::Upstream`].
    Unavailable,
    /// The upstream refused the credential, or wants one and none was sent (HTTP 401).
    Unauthorized,
    /// The upstream knows the credential but does not let it in (HTTP 403).
    Forbidden,
    /// The account's sign-in ended: its user has to sign in to the server again.
    SignInNeeded,
    /// The account's access token could not be read or renewed this time.
    SignInUnavailable,
    /// The upstream wants an OAuth sign-in: its 401 names protected-resource metadata (the MCP authorization spec,
    /// RFC 9728), which the gateway does not drive.
    OauthRequired,
    /// The upstream asked for something the gateway does not drive (a task, or questions the
    /// agent's client cannot show).
    Unsupported,
    /// One of the user's answers holds the stored credential: not sent.
    SecretInAnswer,
    /// A skill file holds the stored credential: withheld whole, never edited.
    SecretInSkill,
    /// The exchange took longer than [`TIMEOUT`].
    Timeout,
    /// The answer could not be scanned (too large or not serializable) or still held the credential after redaction; it is
    /// withheld (design decision 11).
    RedactionFailed,
    /// The client could not be built.
    Internal,
}

impl HopError {
    /// The fixed slug the agent sees.
    pub fn slug(self) -> &'static str {
        match self {
            Self::Denied => "denied",
            Self::DeniedAddress => "denied_address",
            Self::Unreachable => "upstream_unreachable",
            Self::SecretUnavailable => "secret_unavailable",
            Self::SecretUnusable => "secret_unusable",
            Self::SecretTooShort => "secret_too_short",
            Self::Upstream => "upstream_error",
            Self::Unavailable => "upstream_unavailable",
            Self::Unauthorized | Self::Forbidden => "upstream_unauthorized",
            Self::SignInNeeded => "sign_in_needed",
            Self::SignInUnavailable => "sign_in_unavailable",
            Self::OauthRequired => "upstream_oauth_required",
            Self::Unsupported => "upstream_unsupported",
            Self::SecretInAnswer => "input_answer_holds_secret",
            Self::SecretInSkill => "skill_contains_secret",
            Self::Timeout => "upstream_timeout",
            Self::RedactionFailed => "redaction_failed",
            Self::Internal => "internal",
        }
    }
}

/// `tools/list` against the upstream.
pub async fn list_tools(
    deps: &HopDeps<'_>,
    upstream: &McpUpstream,
    agent: AgentIdentity,
    params: Option<PaginatedRequestParams>,
) -> Result<ListToolsResult, HopError> {
    match forward(deps, upstream, agent, Forward::ListTools(params)).await? {
        Answer::Tools(t) => Ok(t),
        _ => Err(HopError::Upstream),
    }
}

/// Every page of the upstream's `skills/list`, at most [`MAX_SKILL_PAGES`]; none when it serves no skills.
pub async fn list_skills(
    deps: &HopDeps<'_>,
    upstream: &McpUpstream,
    agent: AgentIdentity,
) -> Result<Vec<rmcp::model::Skill>, HopError> {
    let mut skills = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_SKILL_PAGES {
        let params = cursor
            .take()
            .map(|c| PaginatedRequestParams::default().with_cursor(Some(c)));
        let page = match forward(deps, upstream, agent, Forward::ListSkills(params)).await? {
            Answer::Skills(s) => s,
            _ => return Err(HopError::Upstream),
        };
        skills.extend(page.skills);
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => return Ok(skills),
        }
    }
    Ok(skills)
}

/// Most `skills/list` pages read from one upstream.
pub const MAX_SKILL_PAGES: usize = 10;

/// `resources/read` of one skill file.
pub async fn read_skill_file(
    deps: &HopDeps<'_>,
    upstream: &McpUpstream,
    agent: AgentIdentity,
    uri: &str,
) -> Result<ReadResourceResult, HopError> {
    let params = ReadResourceRequestParams::new(uri);
    match forward(deps, upstream, agent, Forward::ReadSkillFile(params)).await? {
        Answer::SkillFile(r) => Ok(r),
        _ => Err(HopError::Upstream),
    }
}

/// `tools/call` against the upstream, which may use the elicitation `modes`.
pub async fn call_tool(
    deps: &HopDeps<'_>,
    upstream: &McpUpstream,
    agent: AgentIdentity,
    params: CallToolRequestParams,
    modes: super::elicit::Modes,
) -> Result<CallOutcome, HopError> {
    match forward(deps, upstream, agent, Forward::CallTool(params, modes)).await? {
        Answer::Call(c) => Ok(CallOutcome::Complete(c)),
        Answer::InputRequired(r) => Ok(CallOutcome::InputRequired(r)),
        _ => Err(HopError::Upstream),
    }
}

/// One upstream exchange for `request`, with the credential injected for this exchange only.
pub async fn forward(
    deps: &HopDeps<'_>,
    upstream: &McpUpstream,
    agent: AgentIdentity,
    request: Forward,
) -> Result<Answer, HopError> {
    // Ids and the upstream's config name only: no arguments, results or header.
    let span = tracing::info_span!(
        "mcp.upstream.hop",
        upstream = %upstream.name,
        agent_id = %agent.agent_id,
    );
    async {
        let Some(sign_in) = deps.sign_in.filter(|_| upstream.oauth) else {
            return run(deps, upstream, request, None).await;
        };
        // A 401 means the access token ended before its time, and the request was not carried out: renew it and try
        // once more.
        let refused = |e: &HopError| matches!(e, HopError::Unauthorized | HopError::OauthRequired);
        let token = sign_in.token().await;
        match run(deps, upstream, request.clone(), Some(&token)).await {
            Err(e) if refused(&e) => {}
            answer => return answer,
        }
        let token = sign_in.renew(&token).await.map_err(|f| match f {
            Fault::Ended => HopError::SignInNeeded,
            Fault::Gone | Fault::Passing => HopError::SignInUnavailable,
        })?;
        match run(deps, upstream, request, Some(&token)).await {
            Err(e) if refused(&e) => {
                sign_in.end().await;
                Err(HopError::SignInNeeded)
            }
            answer => answer,
        }
    }
    .instrument(span)
    .await
}

async fn run(
    deps: &HopDeps<'_>,
    upstream: &McpUpstream,
    request: Forward,
    token: Option<&str>,
) -> Result<Answer, HopError> {
    // Never called without the account's sign-in: some servers answer anyone, with another view.
    if upstream.oauth && token.is_none() {
        return Err(HopError::SignInUnavailable);
    }
    // 1-2. Egress before the material: exact origin, address guard, pinned client.
    let url = Url::parse(&upstream.url).map_err(|_| HopError::Denied)?;
    let credential = upstream.credential();
    let binding = Binding {
        // An upstream with no credential: the egress check needs no secret.
        secret_id: credential.map_or(uuid::Uuid::nil(), |c| c.secret_id),
        origin: url.origin().ascii_serialization(),
        header: credential.map_or_else(String::new, |c| c.header.to_owned()),
        template: credential.map_or_else(String::new, |c| c.template.to_owned()),
        allow_private_hosts: upstream.allow_private_hosts,
        ..Binding::default()
    };
    let target = egress::check_with(&binding, &url, deps.resolver, deps.internal_hosts)
        .await
        .map_err(|e| match e {
            EgressError::HostNotAllowed => HopError::Denied,
            EgressError::AddressNotAllowed => HopError::DeniedAddress,
            EgressError::Unresolvable => HopError::Unreachable,
        })?;
    if target.internal() {
        tracing::info!(
            upstream.internal = true,
            "mcp upstream call to an internal host"
        );
    }
    let client = target
        .client(deps.connect_timeout, TIMEOUT)
        .map_err(|_| HopError::Internal)?;

    // 3. Decrypt, render, drop (zeroize) the plaintext. A server with no credential (`auth:
    // none`) gets no header and has nothing to redact. An account's access token goes the same way.
    let sent = match (credential, token) {
        (Some(c), _) => {
            let header_name = HeaderName::from_bytes(c.header.as_bytes())
                .map_err(|_| HopError::SecretUnusable)?;
            let value = deps
                .decryptor
                .decrypt(c.secret_id, c.version)
                .await
                .map_err(|_| HopError::SecretUnavailable)?;
            Some((header_name, c.template, value))
        }
        (None, Some(token)) => Some((
            reqwest::header::AUTHORIZATION,
            "Bearer {secret}",
            SecretBytes::new(token.as_bytes().to_vec()),
        )),
        (None, None) => None,
    };
    let (headers, redactor) = match sent {
        None => (HashMap::new(), None),
        Some((header_name, template, value)) => {
            let header_value =
                crate::relay::render(template, value.expose()).ok_or(HopError::SecretUnusable)?;
            // Encoded forms of values shorter than this are not matched by ls-redact, so an echo
            // could not be caught: refuse rather than forward unscannable (fail closed, as the
            // relay).
            if value.expose().len() < MIN_ENCODED_LEN {
                return Err(HopError::SecretTooShort);
            }
            let redactor =
                Redactor::new(&[Secret::new(crate::relay::REDACTION_LABEL, value.expose())]);
            drop(value);
            // The user's answers never carry the stored credential upstream.
            if let Forward::CallTool(params, _) = &request
                && let Some(answers) = &params.input_responses
            {
                let raw = serde_json::to_vec(answers).map_err(|_| HopError::RedactionFailed)?;
                if !redactor.find(&raw).is_empty() {
                    return Err(HopError::SecretInAnswer);
                }
            }
            (HashMap::from([(header_name, header_value)]), Some(redactor))
        }
    };

    // 4. One exchange; the transport, and the header with it, is dropped when it ends.
    let mut config = StreamableHttpClientTransportConfig::with_uri(target.url().as_str());
    config.retry_config = Arc::new(NeverRetry::default());
    config.allow_stateless = true;
    let config = config
        .custom_headers(headers)
        .max_json_response_size(MAX_MESSAGE)
        .max_sse_event_size(MAX_MESSAGE)
        .reinit_on_expired_session(false);
    let transport =
        move || StreamableHttpClientTransport::with_client(client.clone(), config.clone());
    let wanted = match &request {
        Forward::CallTool(_, modes) => *modes,
        _ => super::elicit::Modes::default(),
    };
    // Skills exist on 2026-07-28 only; a call whose agent takes questions needs it too.
    let modern =
        wanted.any() || matches!(request, Forward::ListSkills(_) | Forward::ReadSkillFile(_));
    let exchange = async move {
        let (mut service, modes) = connect(transport, wanted, modern).await.map_err(|e| {
            let error = refused(&e);
            tracing::warn!(error = error.slug(), "upstream initialize failed");
            error
        })?;
        let answer = match request {
            Forward::Ping => service
                .peer()
                .send_request(ClientRequest::PingRequest(Default::default()))
                .await
                .map(|_| Answer::Pong)
                .map_err(failed),
            Forward::ListTools(params) => service
                .peer()
                .list_tools(params)
                .await
                .map(Answer::Tools)
                .map_err(failed),
            // `call_tool_once`: an `input_required` round is returned for the gateway to relay
            // when the upstream was told the client takes questions; a task is refused.
            Forward::CallTool(params, _) => match service.peer().call_tool_once(params).await {
                Ok(CallToolResponse::Complete(r)) => Ok(Answer::Call(r)),
                Ok(CallToolResponse::InputRequired(r)) if modes.any() => {
                    Ok(Answer::InputRequired(r))
                }
                Ok(_) => Err(HopError::Unsupported),
                Err(e) => Err(failed(e)),
            },
            // A server without the skills extension has none to list.
            Forward::ListSkills(params) => match service.peer().list_skills(params).await {
                Ok(page) => Ok(Answer::Skills(page)),
                Err(ServiceError::McpError(e))
                    if e.code == rmcp::model::ErrorCode::METHOD_NOT_FOUND =>
                {
                    Ok(Answer::Skills(ListSkillsResult::default()))
                }
                Err(e) => Err(failed(e)),
            },
            Forward::ReadSkillFile(params) => service
                .peer()
                .read_resource(params)
                .await
                .map(Answer::SkillFile)
                .map_err(failed),
        };
        let _ = service.close_with_timeout(CLOSE_TIMEOUT).await;
        answer
    };
    let answer = tokio::time::timeout(TIMEOUT, exchange)
        .await
        .unwrap_or(Err(HopError::Timeout))?;
    match redactor {
        Some(redactor) => redact(&redactor, answer),
        None => Ok(answer),
    }
}

/// Opens the upstream session. A call whose agent takes questions asks for the 2026-07-28 revision first
/// (`server/discover`, where `input_required` exists); a server that does not speak it is opened again the way the
/// gateway always has, declaring no questions, so it never sends one the agent could not get. Every other exchange
/// uses `initialize` only.
async fn connect(
    transport: impl Fn() -> StreamableHttpClientTransport<reqwest::Client>,
    wanted: super::elicit::Modes,
    modern: bool,
) -> Result<
    (
        rmcp::service::RunningService<RoleClient, HopClient>,
        super::elicit::Modes,
    ),
    Box<rmcp::service::ClientInitializeError>,
> {
    use rmcp::{ClientLifecycleMode, ClientServiceExt as _};
    if modern {
        let modern = ClientLifecycleMode::Discover {
            preferred_versions: vec![rmcp::model::ProtocolVersion::V_2026_07_28],
        };
        if let Ok(service) = HopClient(wanted)
            .serve_with_lifecycle(transport(), modern)
            .await
        {
            return Ok((service, wanted));
        }
        tracing::debug!("upstream does not speak 2026-07-28, questions not relayed");
    }
    let none = super::elicit::Modes::default();
    let service = HopClient(none).serve(transport()).await.map_err(Box::new)?;
    Ok((service, none))
}

/// Every upstream message passes through the redactor (design decision 11): the answer is
/// serialized whole (tool names, descriptions and schemas; text, structured content and embedded
/// resources of results; the `_meta` objects), redacted in every encoding `ls-redact` knows,
/// re-checked, and parsed back. A message over [`MAX_MESSAGE`] or one that cannot be serialized
/// or parsed back is withheld, never passed unscanned.
fn redact(redactor: &Redactor, answer: Answer) -> Result<Answer, HopError> {
    fn go<T>(redactor: &Redactor, value: &T) -> Result<T, HopError>
    where
        T: serde::Serialize + serde::de::DeserializeOwned,
    {
        let raw = serde_json::to_vec(value).map_err(|_| HopError::RedactionFailed)?;
        if raw.len() > MAX_MESSAGE {
            return Err(HopError::RedactionFailed);
        }
        let clean = redactor.redact_all(&raw);
        drop(raw);
        // Belt and braces: nothing the redactor knows may remain.
        if !redactor.find(&clean).is_empty() {
            return Err(HopError::RedactionFailed);
        }
        serde_json::from_slice(&clean).map_err(|_| HopError::RedactionFailed)
    }
    Ok(match answer {
        Answer::Pong => Answer::Pong,
        Answer::Tools(t) => Answer::Tools(go(redactor, &t)?),
        Answer::Call(c) => Answer::Call(go(redactor, &c)?),
        Answer::InputRequired(r) => Answer::InputRequired(go(redactor, &r)?),
        Answer::Skills(s) => Answer::Skills(go(redactor, &s)?),
        // A skill file is never edited (its digest would no longer match): one holding the credential is withheld.
        Answer::SkillFile(f) => {
            let raw = serde_json::to_vec(&f).map_err(|_| HopError::RedactionFailed)?;
            if raw.len() > MAX_MESSAGE {
                return Err(HopError::RedactionFailed);
            }
            let found = !redactor.find(&raw).is_empty();
            drop(raw);
            if found {
                return Err(HopError::SecretInSkill);
            }
            Answer::SkillFile(f)
        }
    })
}

/// Why `initialize` failed, as far as the gateway tells: an HTTP 401 or 403 is a credential problem, and a 401
/// whose challenge names `resource_metadata` is a server that signs users in with OAuth. A connection that failed,
/// or an HTTP status of 499 or above, is a server that cannot be reached ([`transport`]). Anything else is
/// [`HopError::Upstream`]. Only the status and the presence of that parameter are read, never the upstream's text.
fn refused(e: &rmcp::service::ClientInitializeError) -> HopError {
    use rmcp::service::ClientInitializeError;
    use rmcp::transport::streamable_http_client::StreamableHttpError;
    let ClientInitializeError::TransportError { error, .. } = e else {
        return HopError::Upstream;
    };
    let Some(http) = error
        .error
        .downcast_ref::<StreamableHttpError<reqwest::Error>>()
    else {
        return HopError::Upstream;
    };
    match http {
        StreamableHttpError::InsufficientScope(_) => HopError::Forbidden,
        StreamableHttpError::UnexpectedServerResponse(text) if text.starts_with("HTTP 403") => {
            HopError::Forbidden
        }
        other => unauthorized(other)
            .or_else(|| transport(other))
            .unwrap_or(HopError::Upstream),
    }
}

/// An HTTP 401: the credential is missing, wrong or ended.
fn unauthorized(
    e: &rmcp::transport::streamable_http_client::StreamableHttpError<reqwest::Error>,
) -> Option<HopError> {
    use rmcp::transport::streamable_http_client::StreamableHttpError;
    match e {
        StreamableHttpError::AuthRequired(a) => Some(
            if a.www_authenticate_header
                .to_ascii_lowercase()
                .contains("resource_metadata")
            {
                HopError::OauthRequired
            } else {
                HopError::Unauthorized
            },
        ),
        StreamableHttpError::UnexpectedServerResponse(text) if text.starts_with("HTTP 401") => {
            Some(HopError::Unauthorized)
        }
        _ => None,
    }
}

/// A transport error that says the server cannot be reached: the connection failed or broke, it timed out, or the
/// server answered HTTP 499 or above. `None` for the rest (a 4xx below 499, a message that is not MCP, a body too
/// large), which the server answered.
fn transport(
    e: &rmcp::transport::streamable_http_client::StreamableHttpError<reqwest::Error>,
) -> Option<HopError> {
    use rmcp::transport::streamable_http_client::StreamableHttpError;
    match e {
        StreamableHttpError::HttpStatus(s) => (s.status >= 499).then_some(HopError::Unavailable),
        StreamableHttpError::UnexpectedServerResponse(text) => status_of(text)
            .filter(|s| *s >= 499)
            .map(|_| HopError::Unavailable),
        StreamableHttpError::Client(c) if c.is_timeout() => Some(HopError::Timeout),
        StreamableHttpError::Client(c) if c.is_connect() || c.is_request() || c.is_body() => {
            Some(HopError::Unreachable)
        }
        StreamableHttpError::Io(_) | StreamableHttpError::UnexpectedEndOfStream => {
            Some(HopError::Unreachable)
        }
        _ => None,
    }
}

/// The status of rmcp's `HTTP <status>: …` text, its first three digits only.
fn status_of(text: &str) -> Option<u16> {
    let digits = text.strip_prefix("HTTP ")?.get(..3)?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Wait for the session to close (`DELETE`) after the answer.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Logs the kind of an rmcp error only, never its text (which can quote the upstream's answer). A transport error
/// that says the server cannot be reached is told apart ([`transport`]), and so is a 401, from a server that asks for
/// the credential only after `initialize` or whose token ended meanwhile; everything else is [`HopError::Upstream`].
fn failed(e: ServiceError) -> HopError {
    use rmcp::transport::streamable_http_client::StreamableHttpError;
    let (kind, error) = match &e {
        ServiceError::McpError(_) => ("mcp_error", HopError::Upstream),
        ServiceError::TransportSend(t) => (
            "transport",
            t.error
                .downcast_ref::<StreamableHttpError<reqwest::Error>>()
                .and_then(|e| unauthorized(e).or_else(|| transport(e)))
                .unwrap_or(HopError::Upstream),
        ),
        ServiceError::TransportClosed => ("transport_closed", HopError::Unreachable),
        ServiceError::UnexpectedResponse => ("unexpected_response", HopError::Upstream),
        ServiceError::Timeout { .. } => ("timeout", HopError::Timeout),
        ServiceError::Cancelled { .. } => ("cancelled", HopError::Upstream),
        _ => ("other", HopError::Upstream),
    };
    tracing::warn!(error = kind, slug = error.slug(), "upstream request failed");
    error
}

/// The gateway's side of the upstream exchange: advertises only the elicitation modes it relays
/// for this call (none for `ping` and `tools/list`) and refuses every request the upstream sends to
/// the client except `ping`: questions come back as `input_required`, never as a request.
#[derive(Clone, Copy)]
pub struct HopClient(pub super::elicit::Modes);

impl ClientHandler for HopClient {
    fn get_info(&self) -> ClientConfig {
        ClientConfig::new(
            self.0.capabilities(),
            Implementation::new("locksmith-gateway", env!("CARGO_PKG_VERSION")),
        )
    }

    #[expect(deprecated, reason = "refused, never served")]
    async fn create_message(
        &self,
        _params: CreateMessageRequestParams,
        _context: RequestContext<RoleClient>,
    ) -> Result<CreateMessageResult, McpError> {
        Err(McpError::method_not_found::<CreateMessageRequestMethod>())
    }

    #[expect(deprecated, reason = "refused, never served")]
    async fn list_roots(
        &self,
        _context: RequestContext<RoleClient>,
    ) -> Result<ListRootsResult, McpError> {
        Err(McpError::method_not_found::<ListRootsRequestMethod>())
    }

    async fn create_elicitation(
        &self,
        _request: ElicitRequestParams,
        _context: RequestContext<RoleClient>,
    ) -> Result<ElicitResult, McpError> {
        Err(McpError::method_not_found::<ElicitationCreateRequestMethod>())
    }
}

#[cfg(test)]
#[path = "hop_tests.rs"]
mod tests;
